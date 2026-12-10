package com.portguard.app.core.firewall

import android.content.Context
import android.content.Intent
import android.net.VpnService
import androidx.core.content.ContextCompat
import com.portguard.app.core.scanner.RootShell
import com.portguard.app.core.scanner.VpnSessionTracker
import com.portguard.app.model.DefaultPolicy
import com.portguard.app.model.FirewallMode
import com.portguard.app.model.FirewallStatus
import com.portguard.app.model.PortRule
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update

sealed interface FirewallStartResult {
    data object Started : FirewallStartResult
    data class NeedsVpnPermission(val intent: Intent) : FirewallStartResult
    data class Failed(val message: String) : FirewallStartResult
}

class FirewallController(
    private val context: Context,
    private val rootIptablesManager: RootIptablesManager
) {
    private val appContext = context.applicationContext
    private val _status = MutableStateFlow(FirewallStatus())
    val status: StateFlow<FirewallStatus> = _status.asStateFlow()

    @Volatile
    private var rootActive: Boolean = false

    suspend fun refreshRootAvailability(): Boolean {
        val granted = RootShell.isRootGranted()
        _status.update { it.copy(isRootAvailable = granted) }
        return granted
    }

    fun resolveEffectiveEngine(preferredMode: FirewallMode, isRootAvailable: Boolean): FirewallMode {
        return when (preferredMode) {
            FirewallMode.AUTO -> if (isRootAvailable) FirewallMode.ROOT_IPTABLES else FirewallMode.VPN_NON_ROOT
            FirewallMode.ROOT_IPTABLES -> FirewallMode.ROOT_IPTABLES
            FirewallMode.VPN_NON_ROOT -> FirewallMode.VPN_NON_ROOT
        }
    }

    suspend fun startFirewall(
        preferredMode: FirewallMode,
        rules: List<PortRule>,
        defaultPolicy: DefaultPolicy
    ): FirewallStartResult {
        val isRoot = _status.value.isRootAvailable || refreshRootAvailability()
        val engine = resolveEffectiveEngine(preferredMode, isRoot)

        return when (engine) {
            FirewallMode.ROOT_IPTABLES -> {
                if (!isRoot) {
                    val msg = "未获取到 Root 权限，请授权 su 或切换至免 Root 本地 VPN 模式"
                    _status.update { it.copy(lastError = msg, isRunning = false) }
                    FirewallStartResult.Failed(msg)
                } else {
                    stopVpnServiceInternal()
                    val res = rootIptablesManager.applyRules(rules, defaultPolicy)
                    res.fold(
                        onSuccess = {
                            rootActive = true
                            _status.update {
                                it.copy(
                                    isRunning = true,
                                    activeEngine = FirewallMode.ROOT_IPTABLES,
                                    activeRulesCount = rules.count { r -> r.enabled },
                                    lastError = null
                                )
                            }
                            FirewallStartResult.Started
                        },
                        onFailure = { ex ->
                            rootActive = false
                            val msg = ex.message ?: "iptables 启动失败"
                            _status.update { it.copy(isRunning = false, lastError = msg) }
                            FirewallStartResult.Failed(msg)
                        }
                    )
                }
            }
            FirewallMode.VPN_NON_ROOT, FirewallMode.AUTO -> {
                val prepareIntent = VpnService.prepare(appContext)
                if (prepareIntent != null) {
                    return FirewallStartResult.NeedsVpnPermission(prepareIntent)
                }
                if (rootActive) {
                    rootIptablesManager.clearRules()
                    rootActive = false
                }
                startVpnServiceInternal()
                _status.update {
                    it.copy(
                        isRunning = true,
                        activeEngine = FirewallMode.VPN_NON_ROOT,
                        activeRulesCount = rules.count { r -> r.enabled },
                        lastError = null
                    )
                }
                FirewallStartResult.Started
            }
        }
    }

    suspend fun stopFirewall() {
        stopVpnServiceInternal()
        if (rootActive) {
            rootIptablesManager.clearRules()
            rootActive = false
        }
        _status.update { it.copy(isRunning = false, lastError = null) }
    }

    suspend fun syncRulesIfRunning(rules: List<PortRule>, defaultPolicy: DefaultPolicy) {
        val activeRulesCount = rules.count { it.enabled }
        val vpnRunning = VpnServiceRuntimeState.isRunning.value
        val running = rootActive || vpnRunning

        if (rootActive) {
            val res = rootIptablesManager.applyRules(rules, defaultPolicy)
            res.onFailure { ex ->
                _status.update { it.copy(lastError = ex.message) }
            }
        }

        _status.update {
            it.copy(
                isRunning = running,
                activeRulesCount = activeRulesCount,
                blockedPacketsCount = VpnSessionTracker.getBlockedCount(),
                allowedPacketsCount = VpnSessionTracker.getAllowedCount()
            )
        }
    }

    fun refreshLiveCounters(rules: List<PortRule>) {
        val vpnRunning = VpnServiceRuntimeState.isRunning.value
        _status.update {
            it.copy(
                isRunning = rootActive || vpnRunning,
                activeRulesCount = rules.count { r -> r.enabled },
                blockedPacketsCount = VpnSessionTracker.getBlockedCount(),
                allowedPacketsCount = VpnSessionTracker.getAllowedCount()
            )
        }
    }

    private fun startVpnServiceInternal() {
        val intent = Intent(appContext, PortGuardVpnService::class.java).apply {
            action = PortGuardVpnService.ACTION_START
        }
        ContextCompat.startForegroundService(appContext, intent)
    }

    private fun stopVpnServiceInternal() {
        val intent = Intent(appContext, PortGuardVpnService::class.java).apply {
            action = PortGuardVpnService.ACTION_STOP
        }
        runCatching { appContext.startService(intent) }
    }
}
