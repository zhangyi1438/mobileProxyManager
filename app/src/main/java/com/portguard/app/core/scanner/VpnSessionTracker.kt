package com.portguard.app.core.scanner

import com.portguard.app.model.ConnectionState
import com.portguard.app.model.PortDataSource
import com.portguard.app.model.PortUsageInfo
import com.portguard.app.model.Protocol
import com.portguard.app.model.RuleAction
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicLong

data class LiveVpnSession(
    val key: String,
    val protocol: Protocol,
    val localAddress: String,
    val localPort: Int,
    val remoteAddress: String,
    val remotePort: Int,
    val uid: Int,
    val appName: String,
    val packageName: String,
    val isSystemApp: Boolean,
    val state: ConnectionState,
    val action: RuleAction,
    val bytesSent: Long,
    val bytesReceived: Long,
    val packetCount: Long,
    val lastSeenAt: Long
)

/**
 * Thread-safe registry of live network connections observed by PortGuardVpnService.
 */
object VpnSessionTracker {

    private const val STALE_TIMEOUT_MS = 120_000L
    private const val MAX_SESSIONS = 400

    private val sessions = ConcurrentHashMap<String, LiveVpnSession>()
    private val blockedPackets = AtomicLong(0L)
    private val allowedPackets = AtomicLong(0L)

    fun recordPacket(
        protocol: Protocol,
        localAddress: String,
        localPort: Int,
        remoteAddress: String,
        remotePort: Int,
        uid: Int,
        appName: String,
        packageName: String,
        isSystemApp: Boolean,
        state: ConnectionState,
        action: RuleAction,
        bytesOut: Long,
        bytesIn: Long
    ) {
        if (action == RuleAction.BLOCK) {
            blockedPackets.incrementAndGet()
        } else {
            allowedPackets.incrementAndGet()
        }

        val key = "${protocol.name}:$localAddress:$localPort->$remoteAddress:$remotePort"
        val now = System.currentTimeMillis()
        sessions.compute(key) { _, existing ->
            if (existing == null) {
                LiveVpnSession(
                    key = key,
                    protocol = protocol,
                    localAddress = localAddress,
                    localPort = localPort,
                    remoteAddress = remoteAddress,
                    remotePort = remotePort,
                    uid = uid,
                    appName = appName,
                    packageName = packageName,
                    isSystemApp = isSystemApp,
                    state = state,
                    action = action,
                    bytesSent = bytesOut,
                    bytesReceived = bytesIn,
                    packetCount = 1L,
                    lastSeenAt = now
                )
            } else {
                existing.copy(
                    uid = if (existing.uid < 0 && uid >= 0) uid else existing.uid,
                    appName = if (existing.appName.isBlank() && appName.isNotBlank()) appName else existing.appName,
                    packageName = if (existing.packageName.isBlank() && packageName.isNotBlank()) packageName else existing.packageName,
                    state = state,
                    action = action,
                    bytesSent = existing.bytesSent + bytesOut,
                    bytesReceived = existing.bytesReceived + bytesIn,
                    packetCount = existing.packetCount + 1L,
                    lastSeenAt = now
                )
            }
        }

        if (sessions.size > MAX_SESSIONS) {
            evictStale(now)
        }
    }

    fun snapshot(): List<PortUsageInfo> {
        val now = System.currentTimeMillis()
        evictStale(now)
        return sessions.values.map { s ->
            PortUsageInfo(
                id = "VPN:${s.key}",
                localPort = s.localPort,
                localAddress = s.localAddress,
                remoteAddress = s.remoteAddress,
                remotePort = s.remotePort,
                protocol = s.protocol,
                state = s.state,
                uid = s.uid,
                pid = -1,
                processName = s.packageName,
                appName = s.appName,
                packageName = s.packageName,
                isSystemApp = s.isSystemApp,
                inode = 0L,
                bytesSent = s.bytesSent,
                bytesReceived = s.bytesReceived,
                packetCount = s.packetCount,
                lastSeenAt = s.lastSeenAt,
                source = PortDataSource.VPN_MONITOR,
                effectiveAction = s.action
            )
        }
    }

    fun getBlockedCount(): Long = blockedPackets.get()
    fun getAllowedCount(): Long = allowedPackets.get()

    fun clear() {
        sessions.clear()
        blockedPackets.set(0L)
        allowedPackets.set(0L)
    }

    private fun evictStale(now: Long) {
        val iterator = sessions.entries.iterator()
        while (iterator.hasNext()) {
            val entry = iterator.next()
            if (now - entry.value.lastSeenAt > STALE_TIMEOUT_MS) {
                iterator.remove()
            }
        }
    }
}
