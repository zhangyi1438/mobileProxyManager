package com.portguard.app.core.firewall

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import androidx.core.app.NotificationCompat
import com.portguard.app.MainActivity
import com.portguard.app.PortGuardApplication
import com.portguard.app.R
import com.portguard.app.core.rules.RuleMatcher
import com.portguard.app.core.scanner.AppInfoResolver
import com.portguard.app.core.scanner.VpnSessionTracker
import com.portguard.app.data.local.TrafficLogEntity
import com.portguard.app.model.ConnectionState
import com.portguard.app.model.DefaultPolicy
import com.portguard.app.model.PortRule
import com.portguard.app.model.Protocol
import com.portguard.app.model.RuleAction
import com.portguard.app.model.RuleDirection
import com.portguard.app.model.TrafficLogEntry
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.collectLatest
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import java.io.FileInputStream
import java.io.FileOutputStream
import java.util.concurrent.ConcurrentHashMap

object VpnServiceRuntimeState {
    private val _isRunning = MutableStateFlow(false)
    val isRunning: StateFlow<Boolean> = _isRunning.asStateFlow()

    internal fun setRunning(running: Boolean) {
        _isRunning.value = running
    }
}

class PortGuardVpnService : VpnService() {

    private val serviceScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private var vpnInterface: ParcelFileDescriptor? = null
    private var forwarder: VpnForwarder? = null
    private var packetLoopJob: Job? = null

    @Volatile
    private var cachedRules: List<PortRule> = emptyList()

    @Volatile
    private var cachedDefaultPolicy: DefaultPolicy = DefaultPolicy.ALLOW_ALL

    @Volatile
    private var logAllowedConnections: Boolean = false

    private val recentLogThrottle = ConcurrentHashMap<String, Long>()
    private lateinit var appInfoResolver: AppInfoResolver

    override fun onCreate() {
        super.onCreate()
        appInfoResolver = AppInfoResolver(this)
        observeRulesAndSettings()
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_STOP -> {
                stopVpn()
                stopSelf()
                return START_NOT_STICKY
            }
            ACTION_START, null -> {
                startVpn()
            }
        }
        return START_STICKY
    }

    override fun onRevoke() {
        stopVpn()
        super.onRevoke()
    }

    override fun onDestroy() {
        stopVpn()
        serviceScope.cancel()
        super.onDestroy()
    }

    private fun observeRulesAndSettings() {
        val app = application as PortGuardApplication
        serviceScope.launch {
            app.database.portRuleDao().observeAll().collectLatest { entities ->
                cachedRules = entities.map { it.toDomain() }
            }
        }
        serviceScope.launch {
            app.preferencesManager.settingsFlow.collectLatest { settings ->
                cachedDefaultPolicy = settings.defaultPolicy
                logAllowedConnections = settings.logAllowedConnections
            }
        }
    }

    private fun startVpn() {
        if (vpnInterface != null && VpnServiceRuntimeState.isRunning.value) return

        createNotificationChannel()
        val notification = buildNotification()
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            startForeground(
                NOTIFICATION_ID,
                notification,
                ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE
            )
        } else {
            startForeground(NOTIFICATION_ID, notification)
        }

        val builder = Builder()
            .setSession("PortGuard Local Firewall")
            .setMtu(1500)
            .addAddress("10.88.0.2", 32)
            .addRoute("0.0.0.0", 0)
            .addDnsServer("223.5.5.5")
            .addDnsServer("8.8.8.8")
            .setBlocking(true)

        // Exclude our own package to prevent routing loops
        runCatching { builder.addDisallowedApplication(packageName) }

        val tun = builder.establish() ?: run {
            VpnServiceRuntimeState.setRunning(false)
            stopSelf()
            return
        }

        vpnInterface = tun
        VpnServiceRuntimeState.setRunning(true)

        val tunInput = FileInputStream(tun.fileDescriptor)
        val tunOutput = FileOutputStream(tun.fileDescriptor)
        val localForwarder = VpnForwarder(this, tunOutput, serviceScope)
        forwarder = localForwarder

        packetLoopJob?.cancel()
        packetLoopJob = serviceScope.launch {
            val buffer = ByteArray(32767)
            try {
                while (isActive && vpnInterface != null) {
                    val readLen = tunInput.read(buffer)
                    if (readLen <= 0) continue
                    handlePacket(buffer, readLen, localForwarder)
                }
            } catch (_: Exception) {
                // Expected when TUN fd is closed
            } finally {
                VpnServiceRuntimeState.setRunning(false)
            }
        }
    }

    private fun handlePacket(buffer: ByteArray, length: Int, localForwarder: VpnForwarder) {
        val packet = PacketParser.parse(buffer, length) ?: return

        val uid = appInfoResolver.resolveConnectionUid(
            protocol = packet.protocol,
            localIp = packet.sourceIp,
            localPort = packet.sourcePort,
            remoteIp = packet.destIp,
            remotePort = packet.destPort
        )
        val appInfo = appInfoResolver.resolveByUid(uid)

        val match = RuleMatcher.evaluate(
            localPort = packet.sourcePort,
            remotePort = packet.destPort,
            protocol = packet.protocol,
            direction = RuleDirection.OUTBOUND,
            packageName = appInfo.packageName.ifBlank { null },
            rules = cachedRules,
            defaultPolicy = cachedDefaultPolicy
        )

        val state = when {
            packet.protocol.baseProtocol == Protocol.UDP -> ConnectionState.ACTIVE
            packet.isSyn && !packet.isAck -> ConnectionState.SYN_SENT
            packet.isFin -> ConnectionState.FIN_WAIT1
            packet.isRst -> ConnectionState.CLOSE
            else -> ConnectionState.ESTABLISHED
        }

        VpnSessionTracker.recordPacket(
            protocol = packet.protocol,
            localAddress = packet.sourceIp,
            localPort = packet.sourcePort,
            remoteAddress = packet.destIp,
            remotePort = packet.destPort,
            uid = uid,
            appName = appInfo.appName,
            packageName = appInfo.packageName,
            isSystemApp = appInfo.isSystemApp,
            state = state,
            action = match.action,
            bytesOut = length.toLong(),
            bytesIn = 0L
        )

        if (match.action == RuleAction.BLOCK) {
            if (packet.protocol.baseProtocol == Protocol.TCP) {
                localForwarder.sendTcpReset(packet)
            }
            recordTrafficLogThrottled(packet, uid, appInfo.appName, appInfo.packageName, RuleAction.BLOCK, length.toLong(), match.reason)
            return
        }

        if (logAllowedConnections && (packet.isSyn || packet.protocol.baseProtocol == Protocol.UDP)) {
            recordTrafficLogThrottled(packet, uid, appInfo.appName, appInfo.packageName, RuleAction.ALLOW, length.toLong(), match.reason)
        }

        when (packet.protocol.baseProtocol) {
            Protocol.UDP -> localForwarder.forwardUdp(packet, buffer, uid, appInfo.appName, appInfo.packageName, appInfo.isSystemApp)
            Protocol.TCP -> localForwarder.forwardTcp(packet, buffer, uid, appInfo.appName, appInfo.packageName, appInfo.isSystemApp)
            Protocol.ALL -> Unit
            else -> Unit
        }
    }

    private fun recordTrafficLogThrottled(
        packet: ParsedPacket,
        uid: Int,
        appName: String,
        packageName: String,
        action: RuleAction,
        bytes: Long,
        reason: String
    ) {
        val key = "${action.name}:${packet.protocol.name}:${packet.destIp}:${packet.destPort}:$uid"
        val now = System.currentTimeMillis()
        val last = recentLogThrottle[key] ?: 0L
        if (now - last < 2_500L) return
        recentLogThrottle[key] = now

        val app = application as PortGuardApplication
        serviceScope.launch {
            val entry = TrafficLogEntry(
                timestamp = now,
                protocol = packet.protocol,
                localAddress = packet.sourceIp,
                localPort = packet.sourcePort,
                remoteAddress = packet.destIp,
                remotePort = packet.destPort,
                direction = RuleDirection.OUTBOUND,
                uid = uid,
                appName = appName,
                packageName = packageName,
                action = action,
                bytes = bytes,
                reason = reason
            )
            app.database.trafficLogDao().insert(TrafficLogEntity.fromDomain(entry))
            app.database.trafficLogDao().pruneOld(500)
        }
    }

    private fun stopVpn() {
        packetLoopJob?.cancel()
        packetLoopJob = null
        forwarder?.closeAll()
        forwarder = null
        runCatching { vpnInterface?.close() }
        vpnInterface = null
        VpnServiceRuntimeState.setRunning(false)
        stopForeground(STOP_FOREGROUND_REMOVE)
    }

    private fun createNotificationChannel() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val channel = NotificationChannel(
                CHANNEL_ID,
                getString(R.string.vpn_channel_name),
                NotificationManager.IMPORTANCE_LOW
            ).apply {
                description = getString(R.string.vpn_channel_desc)
            }
            val nm = getSystemService(NotificationManager::class.java)
            nm.createNotificationChannel(channel)
        }
    }

    private fun buildNotification(): Notification {
        val openIntent = PendingIntent.getActivity(
            this,
            0,
            Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )
        val stopIntent = PendingIntent.getService(
            this,
            1,
            Intent(this, PortGuardVpnService::class.java).setAction(ACTION_STOP),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )

        return NotificationCompat.Builder(this, CHANNEL_ID)
            .setSmallIcon(R.drawable.ic_launcher_foreground)
            .setContentTitle("端口卫士防护运行中")
            .setContentText("正在本地监控端口并执行放行/拦截规则")
            .setOngoing(true)
            .setContentIntent(openIntent)
            .addAction(0, "停止防护", stopIntent)
            .build()
    }

    companion object {
        const val ACTION_START = "com.portguard.app.action.VPN_START"
        const val ACTION_STOP = "com.portguard.app.action.VPN_STOP"
        private const val CHANNEL_ID = "portguard_vpn_channel"
        private const val NOTIFICATION_ID = 1042
    }
}
