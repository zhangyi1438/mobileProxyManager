package com.portguard.app.core.scanner

import com.portguard.app.model.ConnectionState
import com.portguard.app.model.PortDataSource
import com.portguard.app.model.PortUsageInfo
import com.portguard.app.model.Protocol
import java.net.InetAddress

object ProcNetParser {

    fun parseProcNet(
        content: String,
        protocol: Protocol,
        source: PortDataSource = PortDataSource.PROC_NET,
        inodeToProcess: Map<Long, Pair<Int, String>> = emptyMap()
    ): List<PortUsageInfo> {
        val results = mutableListOf<PortUsageInfo>()
        val isIpv6 = protocol == Protocol.TCP6 || protocol == Protocol.UDP6
        val lines = content.lineSequence().drop(1) // skip header line

        for (rawLine in lines) {
            val tokens = rawLine.trim().split(WHITESPACE_REGEX)
            if (tokens.size < 10) continue

            val localEndpoint = parseHexEndpoint(tokens[1], isIpv6) ?: continue
            val remoteEndpoint = parseHexEndpoint(tokens[2], isIpv6) ?: continue
            val state = ConnectionState.fromProcHex(tokens[3])
            val uid = tokens[7].toIntOrNull() ?: -1
            val inode = tokens[9].toLongOrNull() ?: 0L
            val procInfo = inodeToProcess[inode]

            val id = "${protocol.name}:${localEndpoint.first}:${localEndpoint.second}->${remoteEndpoint.first}:${remoteEndpoint.second}:$inode"

            results.add(
                PortUsageInfo(
                    id = id,
                    localPort = localEndpoint.second,
                    localAddress = localEndpoint.first,
                    remoteAddress = remoteEndpoint.first,
                    remotePort = remoteEndpoint.second,
                    protocol = protocol,
                    state = if ((protocol == Protocol.UDP || protocol == Protocol.UDP6) && state == ConnectionState.CLOSE && remoteEndpoint.second == 0) {
                        ConnectionState.LISTEN
                    } else {
                        state
                    },
                    uid = uid,
                    pid = procInfo?.first ?: -1,
                    processName = procInfo?.second ?: "",
                    inode = inode,
                    source = source
                )
            )
        }
        return results
    }

    /**
     * Parses `ss -tulnap` output (without header or with header).
     * Example line:
     * tcp LISTEN 0 128 0.0.0.0:5555 0.0.0.0:* users:(("adbd",pid=1242,fd=14))
     */
    fun parseSsOutput(content: String): List<PortUsageInfo> {
        val results = mutableListOf<PortUsageInfo>()
        for (rawLine in content.lineSequence()) {
            val line = rawLine.trim()
            if (line.isEmpty() || line.startsWith("Netid", ignoreCase = true) || line.startsWith("State", ignoreCase = true)) {
                continue
            }
            val tokens = line.split(WHITESPACE_REGEX)
            if (tokens.size < 6) continue

            val netId = tokens[0].lowercase()
            val stateStr = tokens[1]
            val localRaw = tokens[4]
            val remoteRaw = tokens[5]

            val localEndpoint = parseSsEndpoint(localRaw) ?: continue
            val remoteEndpoint = parseSsEndpoint(remoteRaw) ?: ("*" to 0)

            val isV6 = localEndpoint.first.contains(":")
            val protocol = when {
                netId.startsWith("tcp") && isV6 -> Protocol.TCP6
                netId.startsWith("tcp") -> Protocol.TCP
                netId.startsWith("udp") && isV6 -> Protocol.UDP6
                netId.startsWith("udp") -> Protocol.UDP
                else -> continue
            }

            val procSection = if (tokens.size > 6) tokens.subList(6, tokens.size).joinToString(" ") else ""
            val procMatch = SS_PROC_REGEX.find(procSection)
            val processName = procMatch?.groupValues?.getOrNull(1) ?: ""
            val pid = procMatch?.groupValues?.getOrNull(2)?.toIntOrNull() ?: -1

            val uidMatch = SS_UID_REGEX.find(procSection)
            val uid = uidMatch?.groupValues?.getOrNull(1)?.toIntOrNull() ?: -1

            val state = ConnectionState.fromSsState(stateStr)
            val normalizedState = if ((protocol == Protocol.UDP || protocol == Protocol.UDP6) && state == ConnectionState.CLOSE && remoteEndpoint.second == 0) {
                ConnectionState.LISTEN
            } else {
                state
            }

            val id = "SS:${protocol.name}:${localEndpoint.first}:${localEndpoint.second}->${remoteEndpoint.first}:${remoteEndpoint.second}:$pid"
            results.add(
                PortUsageInfo(
                    id = id,
                    localPort = localEndpoint.second,
                    localAddress = localEndpoint.first,
                    remoteAddress = remoteEndpoint.first,
                    remotePort = remoteEndpoint.second,
                    protocol = protocol,
                    state = normalizedState,
                    uid = uid,
                    pid = pid,
                    processName = processName,
                    source = PortDataSource.ROOT_SS
                )
            )
        }
        return results
    }

    internal fun parseHexEndpoint(token: String, isIpv6: Boolean): Pair<String, Int>? {
        val sep = token.lastIndexOf(':')
        if (sep <= 0 || sep >= token.length - 1) return null
        val ipHex = token.substring(0, sep)
        val portHex = token.substring(sep + 1)
        val port = portHex.toIntOrNull(16) ?: return null
        val ip = if (isIpv6) decodeIpv6Hex(ipHex) else decodeIpv4Hex(ipHex)
        return ip to port
    }

    internal fun decodeIpv4Hex(hex: String): String {
        if (hex.length != 8) return hex
        val b0 = hex.substring(6, 8).toIntOrNull(16) ?: return hex
        val b1 = hex.substring(4, 6).toIntOrNull(16) ?: return hex
        val b2 = hex.substring(2, 4).toIntOrNull(16) ?: return hex
        val b3 = hex.substring(0, 2).toIntOrNull(16) ?: return hex
        return "$b0.$b1.$b2.$b3"
    }

    internal fun decodeIpv6Hex(hex: String): String {
        if (hex.length != 32) return hex
        val bytes = ByteArray(16)
        // Linux /proc/net/tcp6 writes IPv6 as four 32-bit little-endian words
        for (wordIndex in 0 until 4) {
            val wordOffset = wordIndex * 8
            val byteOffset = wordIndex * 4
            bytes[byteOffset] = hex.substring(wordOffset + 6, wordOffset + 8).toInt(16).toByte()
            bytes[byteOffset + 1] = hex.substring(wordOffset + 4, wordOffset + 6).toInt(16).toByte()
            bytes[byteOffset + 2] = hex.substring(wordOffset + 2, wordOffset + 4).toInt(16).toByte()
            bytes[byteOffset + 3] = hex.substring(wordOffset, wordOffset + 2).toInt(16).toByte()
        }

        // Check IPv4-mapped IPv6 ::ffff:a.b.c.d
        val isIpv4Mapped = (0 until 10).all { bytes[it].toInt() == 0 } &&
            (bytes[10].toInt() and 0xFF) == 0xFF &&
            (bytes[11].toInt() and 0xFF) == 0xFF
        if (isIpv4Mapped) {
            return "${bytes[12].toInt() and 0xFF}.${bytes[13].toInt() and 0xFF}.${bytes[14].toInt() and 0xFF}.${bytes[15].toInt() and 0xFF}"
        }

        if (bytes.all { it.toInt() == 0 }) return "::"
        if ((0 until 15).all { bytes[it].toInt() == 0 } && bytes[15].toInt() == 1) return "::1"

        return runCatching {
            InetAddress.getByAddress(bytes).hostAddress ?: hex
        }.getOrDefault(hex)
    }

    private fun parseSsEndpoint(raw: String): Pair<String, Int>? {
        val cleaned = raw.trim()
        val lastColon = cleaned.lastIndexOf(':')
        if (lastColon <= 0) return null
        val hostPart = cleaned.substring(0, lastColon)
            .removePrefix("[")
            .removeSuffix("]")
            .substringBefore('%')
        val portPart = cleaned.substring(lastColon + 1)
        val port = if (portPart == "*") 0 else (portPart.toIntOrNull() ?: return null)
        val normalizedHost = when (hostPart) {
            "*" -> "0.0.0.0"
            else -> hostPart
        }
        return normalizedHost to port
    }

    private val WHITESPACE_REGEX = Regex("\\s+")
    private val SS_PROC_REGEX = Regex("""\(\("([^"]+)",pid=(\d+)""")
    private val SS_UID_REGEX = Regex("""uid:(\d+)""")
}
