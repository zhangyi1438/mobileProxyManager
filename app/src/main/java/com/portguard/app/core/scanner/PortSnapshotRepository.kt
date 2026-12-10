package com.portguard.app.core.scanner

import com.portguard.app.core.rules.RuleMatcher
import com.portguard.app.model.ConnectionState
import com.portguard.app.model.DefaultPolicy
import com.portguard.app.model.PortDataSource
import com.portguard.app.model.PortRule
import com.portguard.app.model.PortUsageInfo
import com.portguard.app.model.Protocol
import com.portguard.app.model.RuleDirection
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

class PortSnapshotRepository(
    private val appInfoResolver: AppInfoResolver,
    private val rootPortInspector: RootPortInspector
) {

    suspend fun collectSnapshot(
        useRootIfAvailable: Boolean,
        isRootAvailable: Boolean,
        rules: List<PortRule>,
        defaultPolicy: DefaultPolicy,
        enableDemoFallback: Boolean
    ): List<PortUsageInfo> = withContext(Dispatchers.IO) {
        val raw = mutableListOf<PortUsageInfo>()

        if (useRootIfAvailable && isRootAvailable) {
            raw += rootPortInspector.inspectWithRoot()
        } else {
            // Try direct /proc/net read (works on Android 8-9 / permissive kernels)
            raw += rootPortInspector.inspectProcNetNonRoot()
        }

        // Always merge live VPN monitor sessions (Non-Root Android 10-15 primary live source)
        val vpnSessions = VpnSessionTracker.snapshot()
        raw += vpnSessions

        if (raw.isEmpty() && enableDemoFallback) {
            raw += buildDemoSnapshot()
        }

        // Deduplicate by tuple while preferring entries with richer metadata (PID / bytes)
        val merged = LinkedHashMap<String, PortUsageInfo>()
        for (item in raw) {
            val key = "${item.protocol.baseProtocol.name}:${item.localAddress}:${item.localPort}->${item.remoteAddress}:${item.remotePort}"
            val existing = merged[key]
            if (existing == null) {
                merged[key] = item
            } else {
                merged[key] = existing.copy(
                    pid = if (existing.pid > 0) existing.pid else item.pid,
                    uid = if (existing.uid >= 0) existing.uid else item.uid,
                    processName = existing.processName.ifBlank { item.processName },
                    bytesSent = maxOf(existing.bytesSent, item.bytesSent),
                    bytesReceived = maxOf(existing.bytesReceived, item.bytesReceived),
                    packetCount = maxOf(existing.packetCount, item.packetCount),
                    lastSeenAt = maxOf(existing.lastSeenAt, item.lastSeenAt)
                )
            }
        }

        merged.values.map { entry ->
            val resolved = if (entry.appName.isBlank() && entry.uid >= 0) {
                appInfoResolver.resolveByUid(entry.uid)
            } else {
                null
            }

            val finalAppName = entry.appName.ifBlank {
                resolved?.appName ?: entry.processName.ifBlank { "系统服务" }
            }
            val finalPkg = entry.packageName.ifBlank {
                resolved?.packageName ?: ""
            }
            val finalIsSystem = if (resolved != null) resolved.isSystemApp else entry.isSystemApp

            val direction = if (entry.state == ConnectionState.LISTEN) {
                RuleDirection.INBOUND
            } else {
                RuleDirection.BOTH
            }

            val match = RuleMatcher.evaluate(
                localPort = entry.localPort,
                remotePort = entry.remotePort,
                protocol = entry.protocol,
                direction = direction,
                packageName = finalPkg.ifBlank { null },
                rules = rules,
                defaultPolicy = defaultPolicy
            )

            entry.copy(
                appName = finalAppName,
                packageName = finalPkg,
                isSystemApp = finalIsSystem,
                effectiveAction = match.action,
                matchedRuleId = match.matchedRule?.id
            )
        }.sortedWith(
            compareByDescending<PortUsageInfo> { it.isBlocked }
                .thenByDescending { it.isListening }
                .thenBy { it.displayPort }
        )
    }

    private fun buildDemoSnapshot(): List<PortUsageInfo> {
        val now = System.currentTimeMillis()
        return listOf(
            PortUsageInfo(
                id = "DEMO:1",
                localPort = 5555,
                localAddress = "0.0.0.0",
                remoteAddress = "0.0.0.0",
                remotePort = 0,
                protocol = Protocol.TCP,
                state = ConnectionState.LISTEN,
                uid = 2000,
                pid = 1482,
                processName = "adbd",
                appName = "ADB 无线调试服务",
                packageName = "com.android.shell",
                isSystemApp = true,
                inode = 48219,
                bytesSent = 18_420,
                bytesReceived = 64_120,
                packetCount = 194,
                lastSeenAt = now,
                source = PortDataSource.DEMO_PREVIEW
            ),
            PortUsageInfo(
                id = "DEMO:2",
                localPort = 7890,
                localAddress = "127.0.0.1",
                remoteAddress = "0.0.0.0",
                remotePort = 0,
                protocol = Protocol.TCP,
                state = ConnectionState.LISTEN,
                uid = 10248,
                pid = 9104,
                processName = "libclash.so",
                appName = "本地代理服务",
                packageName = "com.example.proxy",
                isSystemApp = false,
                inode = 91023,
                bytesSent = 2_480_100,
                bytesReceived = 14_920_480,
                packetCount = 8420,
                lastSeenAt = now - 2_000,
                source = PortDataSource.DEMO_PREVIEW
            ),
            PortUsageInfo(
                id = "DEMO:3",
                localPort = 48210,
                localAddress = "192.168.1.108",
                remoteAddress = "142.250.196.78",
                remotePort = 443,
                protocol = Protocol.TCP,
                state = ConnectionState.ESTABLISHED,
                uid = 10185,
                pid = 11205,
                processName = "com.android.chrome",
                appName = "Chrome 浏览器",
                packageName = "com.android.chrome",
                isSystemApp = false,
                inode = 104821,
                bytesSent = 512_400,
                bytesReceived = 4_812_900,
                packetCount = 3190,
                lastSeenAt = now - 500,
                source = PortDataSource.DEMO_PREVIEW
            ),
            PortUsageInfo(
                id = "DEMO:4",
                localPort = 5353,
                localAddress = "0.0.0.0",
                remoteAddress = "224.0.0.251",
                remotePort = 5353,
                protocol = Protocol.UDP,
                state = ConnectionState.LISTEN,
                uid = 1051,
                pid = 792,
                processName = "mdnsd",
                appName = "局域网设备发现 (mDNS)",
                packageName = "android.netd",
                isSystemApp = true,
                inode = 20411,
                bytesSent = 9_600,
                bytesReceived = 21_440,
                packetCount = 86,
                lastSeenAt = now - 4_000,
                source = PortDataSource.DEMO_PREVIEW
            ),
            PortUsageInfo(
                id = "DEMO:5",
                localPort = 51492,
                localAddress = "192.168.1.108",
                remoteAddress = "223.5.5.5",
                remotePort = 53,
                protocol = Protocol.UDP,
                state = ConnectionState.ACTIVE,
                uid = 1051,
                pid = 640,
                processName = "netd",
                appName = "系统 DNS 解析",
                packageName = "android.netd",
                isSystemApp = true,
                inode = 31204,
                bytesSent = 4_280,
                bytesReceived = 11_920,
                packetCount = 62,
                lastSeenAt = now - 1_200,
                source = PortDataSource.DEMO_PREVIEW
            ),
            PortUsageInfo(
                id = "DEMO:6",
                localPort = 8080,
                localAddress = "0.0.0.0",
                remoteAddress = "0.0.0.0",
                remotePort = 0,
                protocol = Protocol.TCP6,
                state = ConnectionState.LISTEN,
                uid = 10312,
                pid = 14820,
                processName = "com.example.fileshare",
                appName = "局域网快传服务",
                packageName = "com.example.fileshare",
                isSystemApp = false,
                inode = 129481,
                bytesSent = 102_400,
                bytesReceived = 890_120,
                packetCount = 612,
                lastSeenAt = now - 7_500,
                source = PortDataSource.DEMO_PREVIEW
            )
        )
    }
}
