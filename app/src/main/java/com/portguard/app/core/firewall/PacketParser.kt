package com.portguard.app.core.firewall

import com.portguard.app.model.Protocol
import java.net.InetAddress

data class ParsedPacket(
    val ipVersion: Int,
    val protocol: Protocol,
    val sourceIp: String,
    val destIp: String,
    val sourceIpBytes: ByteArray,
    val destIpBytes: ByteArray,
    val sourcePort: Int,
    val destPort: Int,
    val ipHeaderLength: Int,
    val transportHeaderLength: Int,
    val payloadOffset: Int,
    val payloadLength: Int,
    val totalLength: Int,
    val tcpFlags: Int = 0,
    val tcpSeqNum: Long = 0L,
    val tcpAckNum: Long = 0L
) {
    val isSyn: Boolean get() = (tcpFlags and TCP_FLAG_SYN) != 0
    val isAck: Boolean get() = (tcpFlags and TCP_FLAG_ACK) != 0
    val isFin: Boolean get() = (tcpFlags and TCP_FLAG_FIN) != 0
    val isRst: Boolean get() = (tcpFlags and TCP_FLAG_RST) != 0
    val isPsh: Boolean get() = (tcpFlags and TCP_FLAG_PSH) != 0

    companion object {
        const val TCP_FLAG_FIN = 0x01
        const val TCP_FLAG_SYN = 0x02
        const val TCP_FLAG_RST = 0x04
        const val TCP_FLAG_PSH = 0x08
        const val TCP_FLAG_ACK = 0x10
    }
}

object PacketParser {

    private const val IPPROTO_TCP = 6
    private const val IPPROTO_UDP = 17

    fun parse(buffer: ByteArray, length: Int): ParsedPacket? {
        if (length < 20) return null
        val version = (buffer[0].toInt() ushr 4) and 0x0F
        return when (version) {
            4 -> parseIpv4(buffer, length)
            6 -> parseIpv6(buffer, length)
            else -> null
        }
    }

    private fun parseIpv4(buffer: ByteArray, length: Int): ParsedPacket? {
        val ihl = (buffer[0].toInt() and 0x0F) * 4
        if (ihl < 20 || length < ihl + 8) return null

        val totalLen = readUint16(buffer, 2).coerceAtMost(length)
        val protoNum = buffer[9].toInt() and 0xFF
        val protocol = when (protoNum) {
            IPPROTO_TCP -> Protocol.TCP
            IPPROTO_UDP -> Protocol.UDP
            else -> return null
        }

        val srcBytes = buffer.copyOfRange(12, 16)
        val dstBytes = buffer.copyOfRange(16, 20)
        val srcIp = formatIpv4(srcBytes)
        val dstIp = formatIpv4(dstBytes)

        val srcPort = readUint16(buffer, ihl)
        val dstPort = readUint16(buffer, ihl + 2)

        return if (protocol == Protocol.TCP) {
            if (length < ihl + 20) return null
            val dataOffset = ((buffer[ihl + 12].toInt() ushr 4) and 0x0F) * 4
            if (dataOffset < 20 || totalLen < ihl + dataOffset) return null
            val flags = buffer[ihl + 13].toInt() and 0x3F
            val seq = readUint32(buffer, ihl + 4)
            val ack = readUint32(buffer, ihl + 8)
            val payloadOffset = ihl + dataOffset
            val payloadLength = (totalLen - payloadOffset).coerceAtLeast(0)
            ParsedPacket(
                ipVersion = 4,
                protocol = Protocol.TCP,
                sourceIp = srcIp,
                destIp = dstIp,
                sourceIpBytes = srcBytes,
                destIpBytes = dstBytes,
                sourcePort = srcPort,
                destPort = dstPort,
                ipHeaderLength = ihl,
                transportHeaderLength = dataOffset,
                payloadOffset = payloadOffset,
                payloadLength = payloadLength,
                totalLength = totalLen,
                tcpFlags = flags,
                tcpSeqNum = seq,
                tcpAckNum = ack
            )
        } else {
            val payloadOffset = ihl + 8
            val udpLen = readUint16(buffer, ihl + 4)
            val payloadLength = (udpLen - 8).coerceIn(0, (totalLen - payloadOffset).coerceAtLeast(0))
            ParsedPacket(
                ipVersion = 4,
                protocol = Protocol.UDP,
                sourceIp = srcIp,
                destIp = dstIp,
                sourceIpBytes = srcBytes,
                destIpBytes = dstBytes,
                sourcePort = srcPort,
                destPort = dstPort,
                ipHeaderLength = ihl,
                transportHeaderLength = 8,
                payloadOffset = payloadOffset,
                payloadLength = payloadLength,
                totalLength = totalLen
            )
        }
    }

    private fun parseIpv6(buffer: ByteArray, length: Int): ParsedPacket? {
        if (length < 48) return null
        val ipHeaderLen = 40
        val payloadLenField = readUint16(buffer, 4)
        val totalLen = (ipHeaderLen + payloadLenField).coerceAtMost(length)
        val nextHeader = buffer[6].toInt() and 0xFF
        val protocol = when (nextHeader) {
            IPPROTO_TCP -> Protocol.TCP6
            IPPROTO_UDP -> Protocol.UDP6
            else -> return null
        }

        val srcBytes = buffer.copyOfRange(8, 24)
        val dstBytes = buffer.copyOfRange(24, 40)
        val srcIp = runCatching { InetAddress.getByAddress(srcBytes).hostAddress ?: "::" }.getOrDefault("::")
        val dstIp = runCatching { InetAddress.getByAddress(dstBytes).hostAddress ?: "::" }.getOrDefault("::")

        val srcPort = readUint16(buffer, ipHeaderLen)
        val dstPort = readUint16(buffer, ipHeaderLen + 2)

        return if (protocol == Protocol.TCP6) {
            if (length < ipHeaderLen + 20) return null
            val dataOffset = ((buffer[ipHeaderLen + 12].toInt() ushr 4) and 0x0F) * 4
            if (dataOffset < 20 || totalLen < ipHeaderLen + dataOffset) return null
            val flags = buffer[ipHeaderLen + 13].toInt() and 0x3F
            val seq = readUint32(buffer, ipHeaderLen + 4)
            val ack = readUint32(buffer, ipHeaderLen + 8)
            val payloadOffset = ipHeaderLen + dataOffset
            val payloadLength = (totalLen - payloadOffset).coerceAtLeast(0)
            ParsedPacket(
                ipVersion = 6,
                protocol = Protocol.TCP6,
                sourceIp = srcIp,
                destIp = dstIp,
                sourceIpBytes = srcBytes,
                destIpBytes = dstBytes,
                sourcePort = srcPort,
                destPort = dstPort,
                ipHeaderLength = ipHeaderLen,
                transportHeaderLength = dataOffset,
                payloadOffset = payloadOffset,
                payloadLength = payloadLength,
                totalLength = totalLen,
                tcpFlags = flags,
                tcpSeqNum = seq,
                tcpAckNum = ack
            )
        } else {
            val payloadOffset = ipHeaderLen + 8
            val udpLen = readUint16(buffer, ipHeaderLen + 4)
            val payloadLength = (udpLen - 8).coerceIn(0, (totalLen - payloadOffset).coerceAtLeast(0))
            ParsedPacket(
                ipVersion = 6,
                protocol = Protocol.UDP6,
                sourceIp = srcIp,
                destIp = dstIp,
                sourceIpBytes = srcBytes,
                destIpBytes = dstBytes,
                sourcePort = srcPort,
                destPort = dstPort,
                ipHeaderLength = ipHeaderLen,
                transportHeaderLength = 8,
                payloadOffset = payloadOffset,
                payloadLength = payloadLength,
                totalLength = totalLen
            )
        }
    }

    fun buildIpv4UdpPacket(
        srcIp: ByteArray,
        dstIp: ByteArray,
        srcPort: Int,
        dstPort: Int,
        payload: ByteArray,
        payloadLength: Int = payload.size
    ): ByteArray {
        val ipHeaderLen = 20
        val udpLen = 8 + payloadLength
        val totalLen = ipHeaderLen + udpLen
        val packet = ByteArray(totalLen)

        writeIpv4Header(packet, totalLen, IPPROTO_UDP, srcIp, dstIp)
        writeUint16(packet, ipHeaderLen, srcPort)
        writeUint16(packet, ipHeaderLen + 2, dstPort)
        writeUint16(packet, ipHeaderLen + 4, udpLen)
        writeUint16(packet, ipHeaderLen + 6, 0)
        if (payloadLength > 0) {
            System.arraycopy(payload, 0, packet, ipHeaderLen + 8, payloadLength)
        }
        val udpChecksum = computeIpv4TransportChecksum(srcIp, dstIp, IPPROTO_UDP, packet, ipHeaderLen, udpLen)
        writeUint16(packet, ipHeaderLen + 6, if (udpChecksum == 0) 0xFFFF else udpChecksum)
        return packet
    }

    fun buildIpv4TcpPacket(
        srcIp: ByteArray,
        dstIp: ByteArray,
        srcPort: Int,
        dstPort: Int,
        seqNum: Long,
        ackNum: Long,
        flags: Int,
        windowSize: Int = 65535,
        payload: ByteArray = ByteArray(0),
        payloadLength: Int = payload.size
    ): ByteArray {
        val ipHeaderLen = 20
        val tcpHeaderLen = 20
        val tcpLen = tcpHeaderLen + payloadLength
        val totalLen = ipHeaderLen + tcpLen
        val packet = ByteArray(totalLen)

        writeIpv4Header(packet, totalLen, IPPROTO_TCP, srcIp, dstIp)
        writeUint16(packet, ipHeaderLen, srcPort)
        writeUint16(packet, ipHeaderLen + 2, dstPort)
        writeUint32(packet, ipHeaderLen + 4, seqNum)
        writeUint32(packet, ipHeaderLen + 8, ackNum)
        packet[ipHeaderLen + 12] = ((tcpHeaderLen / 4) shl 4).toByte()
        packet[ipHeaderLen + 13] = (flags and 0x3F).toByte()
        writeUint16(packet, ipHeaderLen + 14, windowSize)
        writeUint16(packet, ipHeaderLen + 16, 0) // checksum placeholder
        writeUint16(packet, ipHeaderLen + 18, 0) // urgent pointer

        if (payloadLength > 0) {
            System.arraycopy(payload, 0, packet, ipHeaderLen + tcpHeaderLen, payloadLength)
        }

        val tcpChecksum = computeIpv4TransportChecksum(srcIp, dstIp, IPPROTO_TCP, packet, ipHeaderLen, tcpLen)
        writeUint16(packet, ipHeaderLen + 16, tcpChecksum)
        return packet
    }

    private fun writeIpv4Header(
        packet: ByteArray,
        totalLen: Int,
        protocol: Int,
        srcIp: ByteArray,
        dstIp: ByteArray
    ) {
        packet[0] = 0x45.toByte() // IPv4, IHL=5 (20 bytes)
        packet[1] = 0
        writeUint16(packet, 2, totalLen)
        writeUint16(packet, 4, (System.nanoTime() and 0xFFFF).toInt())
        writeUint16(packet, 6, 0x4000) // Don't Fragment
        packet[8] = 64.toByte() // TTL
        packet[9] = protocol.toByte()
        writeUint16(packet, 10, 0) // Checksum placeholder
        System.arraycopy(srcIp, 0, packet, 12, 4)
        System.arraycopy(dstIp, 0, packet, 16, 4)
        val ipChecksum = computeOnesComplementChecksum(packet, 0, 20)
        writeUint16(packet, 10, ipChecksum)
    }

    internal fun computeOnesComplementChecksum(data: ByteArray, offset: Int, length: Int): Int {
        var sum = 0L
        var i = offset
        val end = offset + length
        while (i + 1 < end) {
            val word = ((data[i].toInt() and 0xFF) shl 8) or (data[i + 1].toInt() and 0xFF)
            sum += word
            i += 2
        }
        if (i < end) {
            sum += (data[i].toInt() and 0xFF) shl 8
        }
        while ((sum ushr 16) != 0L) {
            sum = (sum and 0xFFFF) + (sum ushr 16)
        }
        return (sum.inv() and 0xFFFF).toInt()
    }

    internal fun computeIpv4TransportChecksum(
        srcIp: ByteArray,
        dstIp: ByteArray,
        protocol: Int,
        packet: ByteArray,
        transportOffset: Int,
        transportLength: Int
    ): Int {
        var sum = 0L
        // Pseudo-header
        sum += ((srcIp[0].toInt() and 0xFF) shl 8) or (srcIp[1].toInt() and 0xFF)
        sum += ((srcIp[2].toInt() and 0xFF) shl 8) or (srcIp[3].toInt() and 0xFF)
        sum += ((dstIp[0].toInt() and 0xFF) shl 8) or (dstIp[1].toInt() and 0xFF)
        sum += ((dstIp[2].toInt() and 0xFF) shl 8) or (dstIp[3].toInt() and 0xFF)
        sum += protocol.toLong()
        sum += transportLength.toLong()

        var i = transportOffset
        val end = transportOffset + transportLength
        while (i + 1 < end) {
            val word = ((packet[i].toInt() and 0xFF) shl 8) or (packet[i + 1].toInt() and 0xFF)
            sum += word
            i += 2
        }
        if (i < end) {
            sum += (packet[i].toInt() and 0xFF) shl 8
        }
        while ((sum ushr 16) != 0L) {
            sum = (sum and 0xFFFF) + (sum ushr 16)
        }
        return (sum.inv() and 0xFFFF).toInt()
    }

    private fun formatIpv4(bytes: ByteArray): String =
        "${bytes[0].toInt() and 0xFF}.${bytes[1].toInt() and 0xFF}.${bytes[2].toInt() and 0xFF}.${bytes[3].toInt() and 0xFF}"

    private fun readUint16(buf: ByteArray, offset: Int): Int =
        ((buf[offset].toInt() and 0xFF) shl 8) or (buf[offset + 1].toInt() and 0xFF)

    private fun readUint32(buf: ByteArray, offset: Int): Long =
        ((buf[offset].toLong() and 0xFF) shl 24) or
            ((buf[offset + 1].toLong() and 0xFF) shl 16) or
            ((buf[offset + 2].toLong() and 0xFF) shl 8) or
            (buf[offset + 3].toLong() and 0xFF)

    private fun writeUint16(buf: ByteArray, offset: Int, value: Int) {
        buf[offset] = ((value ushr 8) and 0xFF).toByte()
        buf[offset + 1] = (value and 0xFF).toByte()
    }

    private fun writeUint32(buf: ByteArray, offset: Int, value: Long) {
        buf[offset] = ((value ushr 24) and 0xFF).toByte()
        buf[offset + 1] = ((value ushr 16) and 0xFF).toByte()
        buf[offset + 2] = ((value ushr 8) and 0xFF).toByte()
        buf[offset + 3] = (value and 0xFF).toByte()
    }
}
