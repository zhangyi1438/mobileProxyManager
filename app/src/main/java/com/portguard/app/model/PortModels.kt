package com.portguard.app.model

import kotlinx.serialization.Serializable

@Serializable
enum class Protocol(val displayName: String) {
    TCP("TCP"),
    UDP("UDP"),
    TCP6("TCP6"),
    UDP6("UDP6"),
    ALL("TCP/UDP");

    fun matches(other: Protocol): Boolean {
        if (this == ALL || other == ALL) return true
        return when (this) {
            TCP, TCP6 -> other == TCP || other == TCP6
            UDP, UDP6 -> other == UDP || other == UDP6
            ALL -> true
        }
    }

    val baseProtocol: Protocol
        get() = when (this) {
            TCP, TCP6 -> TCP
            UDP, UDP6 -> UDP
            ALL -> ALL
        }
}

@Serializable
enum class ConnectionState(val code: Int, val label: String, val labelZh: String) {
    ESTABLISHED(0x01, "ESTABLISHED", "已建立"),
    SYN_SENT(0x02, "SYN_SENT", "连接请求"),
    SYN_RECV(0x03, "SYN_RECV", "等待确认"),
    FIN_WAIT1(0x04, "FIN_WAIT1", "断开等待1"),
    FIN_WAIT2(0x05, "FIN_WAIT2", "断开等待2"),
    TIME_WAIT(0x06, "TIME_WAIT", "超时等待"),
    CLOSE(0x07, "CLOSE", "已关闭"),
    CLOSE_WAIT(0x08, "CLOSE_WAIT", "等待关闭"),
    LAST_ACK(0x09, "LAST_ACK", "最后确认"),
    LISTEN(0x0A, "LISTEN", "监听中"),
    CLOSING(0x0B, "CLOSING", "正在关闭"),
    ACTIVE(0xFE, "ACTIVE", "活跃"),
    UNKNOWN(0xFF, "UNKNOWN", "未知");

    companion object {
        fun fromProcHex(hex: String): ConnectionState {
            val parsed = hex.trim().toIntOrNull(16) ?: return UNKNOWN
            return entries.firstOrNull { it.code == parsed } ?: UNKNOWN
        }

        fun fromSsState(raw: String): ConnectionState {
            return when (raw.uppercase()) {
                "LISTEN" -> LISTEN
                "ESTAB", "ESTABLISHED" -> ESTABLISHED
                "SYN-SENT", "SYN_SENT" -> SYN_SENT
                "SYN-RECV", "SYN_RECV" -> SYN_RECV
                "FIN-WAIT-1", "FIN_WAIT1" -> FIN_WAIT1
                "FIN-WAIT-2", "FIN_WAIT2" -> FIN_WAIT2
                "TIME-WAIT", "TIME_WAIT" -> TIME_WAIT
                "UNCONN", "CLOSE" -> CLOSE
                "CLOSE-WAIT", "CLOSE_WAIT" -> CLOSE_WAIT
                "LAST-ACK", "LAST_ACK" -> LAST_ACK
                "CLOSING" -> CLOSING
                else -> UNKNOWN
            }
        }
    }
}

@Serializable
enum class RuleDirection(val displayNameZh: String) {
    INBOUND("入站"),
    OUTBOUND("出站"),
    BOTH("双向");

    fun matches(trafficDirection: RuleDirection): Boolean {
        return this == BOTH || trafficDirection == BOTH || this == trafficDirection
    }
}

@Serializable
enum class RuleAction(val displayNameZh: String) {
    ALLOW("开放放行"),
    BLOCK("关闭拦截")
}

@Serializable
enum class DefaultPolicy(val displayNameZh: String, val descriptionZh: String) {
    ALLOW_ALL("默认开放（黑名单模式）", "未命中规则的端口默认允许通信，仅拦截已关闭端口"),
    BLOCK_ALL("默认关闭（白名单模式）", "未命中规则的端口默认拦截，仅放行明确开放的端口")
}

@Serializable
enum class FirewallMode(val displayNameZh: String, val descriptionZh: String) {
    AUTO("自动选择（推荐）", "检测到 Root 时使用 iptables 完整控制，否则启用免 Root 本地 VPN 防火墙"),
    VPN_NON_ROOT("免 Root（本地 VPN）", "通过 Android VpnService 在本机拦截/放行端口并记录连接详情，无需 Root"),
    ROOT_IPTABLES("Root（iptables）", "直接管理 Linux iptables/ip6tables 规则并读取完整系统端口与进程信息")
}

enum class PortDataSource(val displayNameZh: String) {
    ROOT_SS("Root 系统套接字"),
    PROC_NET("/proc/net 内核表"),
    VPN_MONITOR("本地 VPN 实时监控"),
    DEMO_PREVIEW("示例预览数据")
}

enum class RiskLevel(val displayNameZh: String) {
    SAFE("常规"),
    CAUTION("注意"),
    HIGH("高风险")
}

data class WellKnownPortInfo(
    val port: Int,
    val serviceName: String,
    val descriptionZh: String,
    val riskLevel: RiskLevel = RiskLevel.SAFE
)

data class PortUsageInfo(
    val id: String,
    val localPort: Int,
    val localAddress: String,
    val remoteAddress: String,
    val remotePort: Int,
    val protocol: Protocol,
    val state: ConnectionState,
    val uid: Int = -1,
    val pid: Int = -1,
    val processName: String = "",
    val appName: String = "",
    val packageName: String = "",
    val isSystemApp: Boolean = false,
    val inode: Long = 0L,
    val bytesSent: Long = 0L,
    val bytesReceived: Long = 0L,
    val packetCount: Long = 0L,
    val lastSeenAt: Long = System.currentTimeMillis(),
    val source: PortDataSource = PortDataSource.PROC_NET,
    val effectiveAction: RuleAction = RuleAction.ALLOW,
    val matchedRuleId: Long? = null
) {
    val wellKnownInfo: WellKnownPortInfo?
        get() = WellKnownPorts.lookup(localPort) ?: WellKnownPorts.lookup(remotePort)

    val displayPort: Int
        get() = if (state == ConnectionState.LISTEN || localPort <= 1024 || remotePort <= 0) {
            localPort
        } else {
            remotePort
        }

    val isListening: Boolean
        get() = state == ConnectionState.LISTEN

    val isBlocked: Boolean
        get() = effectiveAction == RuleAction.BLOCK
}

@Serializable
data class PortRule(
    val id: Long = 0,
    val portStart: Int,
    val portEnd: Int = portStart,
    val protocol: Protocol = Protocol.ALL,
    val direction: RuleDirection = RuleDirection.BOTH,
    val action: RuleAction = RuleAction.BLOCK,
    val enabled: Boolean = true,
    val packageName: String? = null,
    val note: String = "",
    val updatedAt: Long = System.currentTimeMillis()
) {
    val isRange: Boolean
        get() = portEnd > portStart

    val portLabel: String
        get() = if (isRange) "$portStart-$portEnd" else "$portStart"

    fun matchesPort(port: Int): Boolean = port in portStart..portEnd
}

data class TrafficLogEntry(
    val id: Long = 0,
    val timestamp: Long = System.currentTimeMillis(),
    val protocol: Protocol,
    val localAddress: String,
    val localPort: Int,
    val remoteAddress: String,
    val remotePort: Int,
    val direction: RuleDirection,
    val uid: Int,
    val appName: String,
    val packageName: String,
    val action: RuleAction,
    val bytes: Long,
    val reason: String = ""
)

data class FirewallStatus(
    val isRunning: Boolean = false,
    val activeEngine: FirewallMode = FirewallMode.VPN_NON_ROOT,
    val isRootAvailable: Boolean = false,
    val blockedPacketsCount: Long = 0L,
    val allowedPacketsCount: Long = 0L,
    val activeRulesCount: Int = 0,
    val lastError: String? = null
)
