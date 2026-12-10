package com.portguard.app.core.firewall

import android.net.VpnService
import com.portguard.app.core.scanner.VpnSessionTracker
import com.portguard.app.model.ConnectionState
import com.portguard.app.model.RuleAction
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import java.io.FileOutputStream
import java.net.InetAddress
import java.net.InetSocketAddress
import java.nio.ByteBuffer
import java.nio.channels.DatagramChannel
import java.nio.channels.SocketChannel
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicLong

/**
 * Lightweight user-space IPv4 UDP + TCP forwarder for Non-Root VpnService.
 * Uses VpnService.protect() on upstream sockets so allowed ports communicate
 * normally while blocked ports are dropped (with TCP RST for fast failure).
 */
class VpnForwarder(
    private val vpnService: VpnService,
    private val tunOutput: FileOutputStream,
    private val scope: CoroutineScope
) {
    private val tunWriteLock = Any()
    private val udpSessions = ConcurrentHashMap<String, UdpTunnel>()
    private val tcpSessions = ConcurrentHashMap<String, TcpTunnel>()
    private val initialSeqSeed = AtomicLong(100_000L)

    private class UdpTunnel(
        val key: String,
        val channel: DatagramChannel,
        val clientIpBytes: ByteArray,
        val remoteIpBytes: ByteArray,
        val clientPort: Int,
        val remotePort: Int,
        val readerJob: Job,
        @Volatile var lastActiveAt: Long = System.currentTimeMillis()
    )

    private class TcpTunnel(
        val key: String,
        val channel: SocketChannel,
        val clientIpBytes: ByteArray,
        val remoteIpBytes: ByteArray,
        val clientIp: String,
        val remoteIp: String,
        val clientPort: Int,
        val remotePort: Int,
        val uid: Int,
        val appName: String,
        val packageName: String,
        val isSystemApp: Boolean,
        @Volatile var serverSeq: Long,
        @Volatile var clientNextSeq: Long,
        @Volatile var closed: Boolean = false,
        var readerJob: Job? = null
    )

    fun sendTcpReset(packet: ParsedPacket) {
        if (packet.ipVersion != 4) return
        val rst = PacketParser.buildIpv4TcpPacket(
            srcIp = packet.destIpBytes,
            dstIp = packet.sourceIpBytes,
            srcPort = packet.destPort,
            dstPort = packet.sourcePort,
            seqNum = packet.tcpAckNum,
            ackNum = (packet.tcpSeqNum + maxOf(1, packet.payloadLength)) and 0xFFFFFFFFL,
            flags = ParsedPacket.TCP_FLAG_RST or ParsedPacket.TCP_FLAG_ACK
        )
        writeToTun(rst)
    }

    fun forwardUdp(
        packet: ParsedPacket,
        rawBuffer: ByteArray,
        uid: Int,
        appName: String,
        packageName: String,
        isSystemApp: Boolean
    ) {
        if (packet.ipVersion != 4 || packet.payloadLength <= 0) return
        val key = "${packet.sourceIp}:${packet.sourcePort}->${packet.destIp}:${packet.destPort}"

        val existing = udpSessions[key]
        val tunnel = if (existing != null) {
            existing
        } else {
            val created = createUdpTunnel(key, packet, uid, appName, packageName, isSystemApp) ?: return
            val raced = udpSessions.putIfAbsent(key, created)
            if (raced != null) {
                created.readerJob.cancel()
                runCatching { created.channel.close() }
                raced
            } else {
                created
            }
        }

        tunnel.lastActiveAt = System.currentTimeMillis()
        runCatching {
            val payloadBuf = ByteBuffer.wrap(rawBuffer, packet.payloadOffset, packet.payloadLength)
            tunnel.channel.write(payloadBuf)
        }.onFailure {
            closeUdpTunnel(key)
        }
    }

    fun forwardTcp(
        packet: ParsedPacket,
        rawBuffer: ByteArray,
        uid: Int,
        appName: String,
        packageName: String,
        isSystemApp: Boolean
    ) {
        if (packet.ipVersion != 4) return
        val key = "${packet.sourceIp}:${packet.sourcePort}->${packet.destIp}:${packet.destPort}"

        if (packet.isRst) {
            closeTcpTunnel(key)
            return
        }

        if (packet.isSyn && !packet.isAck) {
            closeTcpTunnel(key)
            scope.launch(Dispatchers.IO) {
                openTcpTunnel(key, packet, uid, appName, packageName, isSystemApp)
            }
            return
        }

        val tunnel = tcpSessions[key] ?: run {
            if (!packet.isFin) sendTcpReset(packet)
            return
        }

        if (packet.payloadLength > 0) {
            val payloadCopy = rawBuffer.copyOfRange(packet.payloadOffset, packet.payloadOffset + packet.payloadLength)
            tunnel.clientNextSeq = (packet.tcpSeqNum + packet.payloadLength) and 0xFFFFFFFFL
            scope.launch(Dispatchers.IO) {
                runCatching {
                    val buf = ByteBuffer.wrap(payloadCopy)
                    while (buf.hasRemaining()) {
                        tunnel.channel.write(buf)
                    }
                    // Acknowledge received client payload
                    val ackPacket = PacketParser.buildIpv4TcpPacket(
                        srcIp = tunnel.remoteIpBytes,
                        dstIp = tunnel.clientIpBytes,
                        srcPort = tunnel.remotePort,
                        dstPort = tunnel.clientPort,
                        seqNum = tunnel.serverSeq,
                        ackNum = tunnel.clientNextSeq,
                        flags = ParsedPacket.TCP_FLAG_ACK
                    )
                    writeToTun(ackPacket)
                }.onFailure {
                    sendTcpReset(packet)
                    closeTcpTunnel(key)
                }
            }
        }

        if (packet.isFin) {
            tunnel.clientNextSeq = (packet.tcpSeqNum + packet.payloadLength + 1) and 0xFFFFFFFFL
            val finAck = PacketParser.buildIpv4TcpPacket(
                srcIp = tunnel.remoteIpBytes,
                dstIp = tunnel.clientIpBytes,
                srcPort = tunnel.remotePort,
                dstPort = tunnel.clientPort,
                seqNum = tunnel.serverSeq,
                ackNum = tunnel.clientNextSeq,
                flags = ParsedPacket.TCP_FLAG_FIN or ParsedPacket.TCP_FLAG_ACK
            )
            writeToTun(finAck)
            closeTcpTunnel(key)
        }
    }

    private fun createUdpTunnel(
        key: String,
        packet: ParsedPacket,
        uid: Int,
        appName: String,
        packageName: String,
        isSystemApp: Boolean
    ): UdpTunnel? {
        return runCatching {
            val channel = DatagramChannel.open()
            if (!vpnService.protect(channel.socket())) {
                channel.close()
                return null
            }
            channel.configureBlocking(true)
            channel.socket().soTimeout = 30_000
            channel.connect(InetSocketAddress(InetAddress.getByAddress(packet.destIpBytes), packet.destPort))

            val clientIpBytes = packet.sourceIpBytes.copyOf()
            val remoteIpBytes = packet.destIpBytes.copyOf()

            val readerJob = scope.launch(Dispatchers.IO) {
                val readBuf = ByteArray(4096)
                val bb = ByteBuffer.wrap(readBuf)
                try {
                    while (isActive && channel.isOpen) {
                        bb.clear()
                        val readBytes = channel.read(bb)
                        if (readBytes <= 0) break
                        val reply = PacketParser.buildIpv4UdpPacket(
                            srcIp = remoteIpBytes,
                            dstIp = clientIpBytes,
                            srcPort = packet.destPort,
                            dstPort = packet.sourcePort,
                            payload = readBuf,
                            payloadLength = readBytes
                        )
                        writeToTun(reply)
                        VpnSessionTracker.recordPacket(
                            protocol = packet.protocol,
                            localAddress = packet.sourceIp,
                            localPort = packet.sourcePort,
                            remoteAddress = packet.destIp,
                            remotePort = packet.destPort,
                            uid = uid,
                            appName = appName,
                            packageName = packageName,
                            isSystemApp = isSystemApp,
                            state = ConnectionState.ACTIVE,
                            action = RuleAction.ALLOW,
                            bytesOut = 0L,
                            bytesIn = readBytes.toLong()
                        )
                    }
                } catch (_: Exception) {
                    // Timeout or closed
                } finally {
                    closeUdpTunnel(key)
                }
            }

            UdpTunnel(
                key = key,
                channel = channel,
                clientIpBytes = clientIpBytes,
                remoteIpBytes = remoteIpBytes,
                clientPort = packet.sourcePort,
                remotePort = packet.destPort,
                readerJob = readerJob
            )
        }.getOrNull()
    }

    private fun openTcpTunnel(
        key: String,
        synPacket: ParsedPacket,
        uid: Int,
        appName: String,
        packageName: String,
        isSystemApp: Boolean
    ) {
        val channel = runCatching {
            val ch = SocketChannel.open()
            if (!vpnService.protect(ch.socket())) {
                ch.close()
                return
            }
            ch.configureBlocking(true)
            ch.socket().connect(
                InetSocketAddress(InetAddress.getByAddress(synPacket.destIpBytes), synPacket.destPort),
                8_000
            )
            ch
        }.getOrElse {
            sendTcpReset(synPacket)
            return
        }

        val serverInitSeq = initialSeqSeed.addAndGet(64_000L) and 0xFFFFFFFFL
        val clientNextSeq = (synPacket.tcpSeqNum + 1) and 0xFFFFFFFFL
        val tunnel = TcpTunnel(
            key = key,
            channel = channel,
            clientIpBytes = synPacket.sourceIpBytes.copyOf(),
            remoteIpBytes = synPacket.destIpBytes.copyOf(),
            clientIp = synPacket.sourceIp,
            remoteIp = synPacket.destIp,
            clientPort = synPacket.sourcePort,
            remotePort = synPacket.destPort,
            uid = uid,
            appName = appName,
            packageName = packageName,
            isSystemApp = isSystemApp,
            serverSeq = serverInitSeq,
            clientNextSeq = clientNextSeq
        )
        tcpSessions[key] = tunnel

        // Send SYN-ACK to client
        val synAck = PacketParser.buildIpv4TcpPacket(
            srcIp = tunnel.remoteIpBytes,
            dstIp = tunnel.clientIpBytes,
            srcPort = tunnel.remotePort,
            dstPort = tunnel.clientPort,
            seqNum = serverInitSeq,
            ackNum = clientNextSeq,
            flags = ParsedPacket.TCP_FLAG_SYN or ParsedPacket.TCP_FLAG_ACK
        )
        tunnel.serverSeq = (serverInitSeq + 1) and 0xFFFFFFFFL
        writeToTun(synAck)

        // Start upstream reader -> client TUN writer
        tunnel.readerJob = scope.launch(Dispatchers.IO) {
            val readBuf = ByteArray(1360) // Safe MSS below 1500 MTU
            val bb = ByteBuffer.wrap(readBuf)
            try {
                while (isActive && !tunnel.closed && channel.isOpen) {
                    bb.clear()
                    val n = channel.read(bb)
                    if (n < 0) {
                        val fin = PacketParser.buildIpv4TcpPacket(
                            srcIp = tunnel.remoteIpBytes,
                            dstIp = tunnel.clientIpBytes,
                            srcPort = tunnel.remotePort,
                            dstPort = tunnel.clientPort,
                            seqNum = tunnel.serverSeq,
                            ackNum = tunnel.clientNextSeq,
                            flags = ParsedPacket.TCP_FLAG_FIN or ParsedPacket.TCP_FLAG_ACK
                        )
                        tunnel.serverSeq = (tunnel.serverSeq + 1) and 0xFFFFFFFFL
                        writeToTun(fin)
                        break
                    }
                    if (n > 0) {
                        val dataPkt = PacketParser.buildIpv4TcpPacket(
                            srcIp = tunnel.remoteIpBytes,
                            dstIp = tunnel.clientIpBytes,
                            srcPort = tunnel.remotePort,
                            dstPort = tunnel.clientPort,
                            seqNum = tunnel.serverSeq,
                            ackNum = tunnel.clientNextSeq,
                            flags = ParsedPacket.TCP_FLAG_PSH or ParsedPacket.TCP_FLAG_ACK,
                            payload = readBuf,
                            payloadLength = n
                        )
                        tunnel.serverSeq = (tunnel.serverSeq + n) and 0xFFFFFFFFL
                        writeToTun(dataPkt)

                        VpnSessionTracker.recordPacket(
                            protocol = synPacket.protocol,
                            localAddress = tunnel.clientIp,
                            localPort = tunnel.clientPort,
                            remoteAddress = tunnel.remoteIp,
                            remotePort = tunnel.remotePort,
                            uid = tunnel.uid,
                            appName = tunnel.appName,
                            packageName = tunnel.packageName,
                            isSystemApp = tunnel.isSystemApp,
                            state = ConnectionState.ESTABLISHED,
                            action = RuleAction.ALLOW,
                            bytesOut = 0L,
                            bytesIn = n.toLong()
                        )
                    }
                }
            } catch (_: Exception) {
                // Connection reset or closed
            } finally {
                closeTcpTunnel(key)
            }
        }
    }

    private fun writeToTun(packet: ByteArray) {
        synchronized(tunWriteLock) {
            runCatching {
                tunOutput.write(packet)
            }
        }
    }

    private fun closeUdpTunnel(key: String) {
        udpSessions.remove(key)?.let { tunnel ->
            tunnel.readerJob.cancel()
            runCatching { tunnel.channel.close() }
        }
    }

    private fun closeTcpTunnel(key: String) {
        tcpSessions.remove(key)?.let { tunnel ->
            tunnel.closed = true
            tunnel.readerJob?.cancel()
            runCatching { tunnel.channel.close() }
        }
    }

    fun closeAll() {
        udpSessions.keys.toList().forEach { closeUdpTunnel(it) }
        tcpSessions.keys.toList().forEach { closeTcpTunnel(it) }
    }
}
