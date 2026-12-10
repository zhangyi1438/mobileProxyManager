package com.portguard.app.data.local

import androidx.room.Entity
import androidx.room.PrimaryKey
import com.portguard.app.model.PortRule
import com.portguard.app.model.Protocol
import com.portguard.app.model.RuleAction
import com.portguard.app.model.RuleDirection
import com.portguard.app.model.TrafficLogEntry

@Entity(tableName = "port_rules")
data class PortRuleEntity(
    @PrimaryKey(autoGenerate = true) val id: Long = 0,
    val portStart: Int,
    val portEnd: Int,
    val protocol: String,
    val direction: String,
    val action: String,
    val enabled: Boolean,
    val packageName: String?,
    val note: String,
    val updatedAt: Long
) {
    fun toDomain(): PortRule = PortRule(
        id = id,
        portStart = portStart,
        portEnd = portEnd,
        protocol = runCatching { Protocol.valueOf(protocol) }.getOrDefault(Protocol.ALL),
        direction = runCatching { RuleDirection.valueOf(direction) }.getOrDefault(RuleDirection.BOTH),
        action = runCatching { RuleAction.valueOf(action) }.getOrDefault(RuleAction.BLOCK),
        enabled = enabled,
        packageName = packageName,
        note = note,
        updatedAt = updatedAt
    )

    companion object {
        fun fromDomain(rule: PortRule): PortRuleEntity = PortRuleEntity(
            id = rule.id,
            portStart = rule.portStart,
            portEnd = rule.portEnd,
            protocol = rule.protocol.name,
            direction = rule.direction.name,
            action = rule.action.name,
            enabled = rule.enabled,
            packageName = rule.packageName,
            note = rule.note,
            updatedAt = rule.updatedAt
        )
    }
}

@Entity(tableName = "traffic_logs")
data class TrafficLogEntity(
    @PrimaryKey(autoGenerate = true) val id: Long = 0,
    val timestamp: Long,
    val protocol: String,
    val localAddress: String,
    val localPort: Int,
    val remoteAddress: String,
    val remotePort: Int,
    val direction: String,
    val uid: Int,
    val appName: String,
    val packageName: String,
    val action: String,
    val bytes: Long,
    val reason: String
) {
    fun toDomain(): TrafficLogEntry = TrafficLogEntry(
        id = id,
        timestamp = timestamp,
        protocol = runCatching { Protocol.valueOf(protocol) }.getOrDefault(Protocol.TCP),
        localAddress = localAddress,
        localPort = localPort,
        remoteAddress = remoteAddress,
        remotePort = remotePort,
        direction = runCatching { RuleDirection.valueOf(direction) }.getOrDefault(RuleDirection.OUTBOUND),
        uid = uid,
        appName = appName,
        packageName = packageName,
        action = runCatching { RuleAction.valueOf(action) }.getOrDefault(RuleAction.ALLOW),
        bytes = bytes,
        reason = reason
    )

    companion object {
        fun fromDomain(entry: TrafficLogEntry): TrafficLogEntity = TrafficLogEntity(
            id = entry.id,
            timestamp = entry.timestamp,
            protocol = entry.protocol.name,
            localAddress = entry.localAddress,
            localPort = entry.localPort,
            remoteAddress = entry.remoteAddress,
            remotePort = entry.remotePort,
            direction = entry.direction.name,
            uid = entry.uid,
            appName = entry.appName,
            packageName = entry.packageName,
            action = entry.action.name,
            bytes = entry.bytes,
            reason = entry.reason
        )
    }
}
