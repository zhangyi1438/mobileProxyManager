package com.portguard.app.ui.viewmodel

import android.app.Application
import android.content.Intent
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import com.portguard.app.PortGuardApplication
import com.portguard.app.core.firewall.FirewallStartResult
import com.portguard.app.core.firewall.VpnServiceRuntimeState
import com.portguard.app.data.local.AppSettings
import com.portguard.app.data.local.PortRuleEntity
import com.portguard.app.model.ConnectionState
import com.portguard.app.model.DefaultPolicy
import com.portguard.app.model.FirewallMode
import com.portguard.app.model.FirewallStatus
import com.portguard.app.model.PortRule
import com.portguard.app.model.PortUsageInfo
import com.portguard.app.model.Protocol
import com.portguard.app.model.RiskLevel
import com.portguard.app.model.RuleAction
import com.portguard.app.model.RuleDirection
import com.portguard.app.model.TrafficLogEntry
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.collectLatest
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.serialization.decodeFromString
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json

enum class PortFilter(val label: String) {
    ALL("全部"),
    LISTENING("监听中"),
    ESTABLISHED("已建立"),
    BLOCKED("已关闭/拦截"),
    TCP("TCP"),
    UDP("UDP"),
    HIGH_RISK("高风险")
}

enum class LogFilter(val label: String) {
    ALL("全部日志"),
    BLOCKED("仅拦截"),
    ALLOWED("仅放行")
}

data class PortGuardUiState(
    val allPorts: List<PortUsageInfo> = emptyList(),
    val filteredPorts: List<PortUsageInfo> = emptyList(),
    val searchQuery: String = "",
    val selectedPortFilter: PortFilter = PortFilter.ALL,
    val rules: List<PortRule> = emptyList(),
    val logs: List<TrafficLogEntry> = emptyList(),
    val filteredLogs: List<TrafficLogEntry> = emptyList(),
    val selectedLogFilter: LogFilter = LogFilter.ALL,
    val settings: AppSettings = AppSettings(),
    val firewallStatus: FirewallStatus = FirewallStatus(),
    val selectedPortDetail: PortUsageInfo? = null,
    val isRefreshing: Boolean = false,
    val pendingVpnConsentIntent: Intent? = null,
    val snackbarMessage: String? = null
) {
    val listeningCount: Int get() = allPorts.count { it.isListening }
    val establishedCount: Int get() = allPorts.count { it.state == ConnectionState.ESTABLISHED }
    val blockedPortCount: Int get() = allPorts.count { it.isBlocked }
    val highRiskPortCount: Int get() = allPorts.count { it.wellKnownInfo?.riskLevel == RiskLevel.HIGH }
}

class PortGuardViewModel(application: Application) : AndroidViewModel(application) {

    private val app = application as PortGuardApplication
    private val ruleDao = app.database.portRuleDao()
    private val logDao = app.database.trafficLogDao()
    private val prefs = app.preferencesManager
    private val snapshotRepo = app.portSnapshotRepository
    private val firewallController = app.firewallController

    private val json = Json {
        prettyPrint = true
        ignoreUnknownKeys = true
    }

    private val _uiState = MutableStateFlow(PortGuardUiState())
    val uiState: StateFlow<PortGuardUiState> = _uiState.asStateFlow()

    init {
        viewModelScope.launch {
            seedDefaultRulesIfNeeded()
            firewallController.refreshRootAvailability()
            refreshPorts()
        }

        // Observe Rules
        viewModelScope.launch {
            ruleDao.observeAll().collectLatest { entities ->
                val domainRules = entities.map { it.toDomain() }
                _uiState.update { it.copy(rules = domainRules) }
                firewallController.syncRulesIfRunning(domainRules, _uiState.value.settings.defaultPolicy)
                refreshPorts()
            }
        }

        // Observe Traffic Logs
        viewModelScope.launch {
            logDao.observeRecent(300).collectLatest { entities ->
                val domainLogs = entities.map { it.toDomain() }
                _uiState.update { state ->
                    state.copy(
                        logs = domainLogs,
                        filteredLogs = applyLogFilter(domainLogs, state.selectedLogFilter)
                    )
                }
            }
        }

        // Observe Settings
        viewModelScope.launch {
            prefs.settingsFlow.collectLatest { settings ->
                _uiState.update { it.copy(settings = settings) }
                firewallController.syncRulesIfRunning(_uiState.value.rules, settings.defaultPolicy)
                refreshPorts()
            }
        }

        // Observe FirewallController status
        viewModelScope.launch {
            firewallController.status.collectLatest { status ->
                _uiState.update { it.copy(firewallStatus = status) }
            }
        }

        // Observe VPN runtime state
        viewModelScope.launch {
            VpnServiceRuntimeState.isRunning.collectLatest {
                firewallController.refreshLiveCounters(_uiState.value.rules)
            }
        }

        // Periodic port snapshot refresh loop
        viewModelScope.launch {
            while (isActive) {
                val intervalSec = _uiState.value.settings.refreshIntervalSeconds.coerceIn(1, 30)
                delay(intervalSec * 1000L)
                firewallController.refreshLiveCounters(_uiState.value.rules)
                refreshPorts(silent = true)
            }
        }
    }

    private suspend fun seedDefaultRulesIfNeeded() {
        val currentSettings = prefs.settingsFlow.first()
        if (currentSettings.seededDefaults) return
        val existing = ruleDao.getAll()
        if (existing.isEmpty()) {
            val defaults = listOf(
                PortRule(
                    portStart = 23,
                    portEnd = 23,
                    protocol = Protocol.TCP,
                    direction = RuleDirection.BOTH,
                    action = RuleAction.BLOCK,
                    enabled = true,
                    note = "关闭高风险明文 Telnet 端口"
                ),
                PortRule(
                    portStart = 445,
                    portEnd = 445,
                    protocol = Protocol.TCP,
                    direction = RuleDirection.BOTH,
                    action = RuleAction.BLOCK,
                    enabled = true,
                    note = "关闭 SMB 文件共享高风险端口"
                ),
                PortRule(
                    portStart = 5555,
                    portEnd = 5555,
                    protocol = Protocol.TCP,
                    direction = RuleDirection.INBOUND,
                    action = RuleAction.BLOCK,
                    enabled = false,
                    note = "无线 ADB 调试端口（按需一键关闭）"
                )
            )
            ruleDao.upsertAll(defaults.map { PortRuleEntity.fromDomain(it) })
        }
        prefs.markDefaultsSeeded()
    }

    fun refreshPorts(silent: Boolean = false) {
        viewModelScope.launch {
            if (!silent) {
                _uiState.update { it.copy(isRefreshing = true) }
            }
            val state = _uiState.value
            val useRoot = state.settings.firewallMode != FirewallMode.VPN_NON_ROOT
            val snapshot = snapshotRepo.collectSnapshot(
                useRootIfAvailable = useRoot,
                isRootAvailable = state.firewallStatus.isRootAvailable,
                rules = state.rules,
                defaultPolicy = state.settings.defaultPolicy,
                enableDemoFallback = state.settings.enableDemoFallback
            )

            _uiState.update { current ->
                val updatedSelected = current.selectedPortDetail?.let { sel ->
                    snapshot.firstOrNull { it.id == sel.id } ?: sel
                }
                current.copy(
                    allPorts = snapshot,
                    filteredPorts = applyPortFilters(
                        ports = snapshot,
                        query = current.searchQuery,
                        filter = current.selectedPortFilter,
                        showSystemApps = current.settings.showSystemApps
                    ),
                    selectedPortDetail = updatedSelected,
                    isRefreshing = false
                )
            }
        }
    }

    fun toggleFirewall() {
        viewModelScope.launch {
            val state = _uiState.value
            if (state.firewallStatus.isRunning) {
                firewallController.stopFirewall()
                showMessage("端口防护已停止")
            } else {
                startFirewallInternal()
            }
        }
    }

    fun onVpnPermissionResult(granted: Boolean) {
        _uiState.update { it.copy(pendingVpnConsentIntent = null) }
        if (granted) {
            viewModelScope.launch {
                startFirewallInternal()
            }
        } else {
            showMessage("未授予本地 VPN 权限，无法启动免 Root 防护")
        }
    }

    private suspend fun startFirewallInternal() {
        val state = _uiState.value
        when (val result = firewallController.startFirewall(
            preferredMode = state.settings.firewallMode,
            rules = state.rules,
            defaultPolicy = state.settings.defaultPolicy
        )) {
            is FirewallStartResult.Started -> {
                val engineName = firewallController.status.value.activeEngine.displayNameZh
                showMessage("已启动端口防护（$engineName）")
                refreshPorts()
            }
            is FirewallStartResult.NeedsVpnPermission -> {
                _uiState.update { it.copy(pendingVpnConsentIntent = result.intent) }
            }
            is FirewallStartResult.Failed -> {
                showMessage(result.message)
            }
        }
    }

    fun updateSearchQuery(query: String) {
        _uiState.update { state ->
            state.copy(
                searchQuery = query,
                filteredPorts = applyPortFilters(
                    ports = state.allPorts,
                    query = query,
                    filter = state.selectedPortFilter,
                    showSystemApps = state.settings.showSystemApps
                )
            )
        }
    }

    fun selectPortFilter(filter: PortFilter) {
        _uiState.update { state ->
            state.copy(
                selectedPortFilter = filter,
                filteredPorts = applyPortFilters(
                    ports = state.allPorts,
                    query = state.searchQuery,
                    filter = filter,
                    showSystemApps = state.settings.showSystemApps
                )
            )
        }
    }

    fun selectLogFilter(filter: LogFilter) {
        _uiState.update { state ->
            state.copy(
                selectedLogFilter = filter,
                filteredLogs = applyLogFilter(state.logs, filter)
            )
        }
    }

    fun openPortDetail(port: PortUsageInfo) {
        _uiState.update { it.copy(selectedPortDetail = port) }
    }

    fun closePortDetail() {
        _uiState.update { it.copy(selectedPortDetail = null) }
    }

    /**
     * Quick toggle from port list or detail sheet: switches a port between OPEN (ALLOW) and CLOSED (BLOCK).
     */
    fun togglePortOpenState(portInfo: PortUsageInfo) {
        viewModelScope.launch {
            val targetPort = portInfo.displayPort
            val desiredAction = if (portInfo.isBlocked) RuleAction.ALLOW else RuleAction.BLOCK
            val existing = _uiState.value.rules.firstOrNull {
                !it.isRange && it.portStart == targetPort &&
                    it.protocol.matches(portInfo.protocol) &&
                    it.packageName.isNullOrBlank()
            }

            val updatedRule = if (existing != null) {
                existing.copy(
                    action = desiredAction,
                    enabled = true,
                    updatedAt = System.currentTimeMillis()
                )
            } else {
                PortRule(
                    portStart = targetPort,
                    portEnd = targetPort,
                    protocol = portInfo.protocol.baseProtocol,
                    direction = if (portInfo.isListening) RuleDirection.INBOUND else RuleDirection.BOTH,
                    action = desiredAction,
                    enabled = true,
                    note = portInfo.wellKnownInfo?.serviceName
                        ?: portInfo.appName.ifBlank { "端口 $targetPort 快速规则" }
                )
            }

            ruleDao.upsert(PortRuleEntity.fromDomain(updatedRule))
            val actionLabel = if (desiredAction == RuleAction.ALLOW) "已开放放行" else "已关闭拦截"
            showMessage("端口 $targetPort $actionLabel")
        }
    }

    fun saveRule(rule: PortRule) {
        viewModelScope.launch {
            val normalized = rule.copy(
                portStart = minOf(rule.portStart, rule.portEnd).coerceIn(1, 65535),
                portEnd = maxOf(rule.portStart, rule.portEnd).coerceIn(1, 65535),
                updatedAt = System.currentTimeMillis()
            )
            ruleDao.upsert(PortRuleEntity.fromDomain(normalized))
            showMessage("已保存端口 ${normalized.portLabel} 规则")
        }
    }

    fun toggleRuleEnabled(rule: PortRule, enabled: Boolean) {
        viewModelScope.launch {
            ruleDao.setEnabled(rule.id, enabled)
        }
    }

    fun deleteRule(rule: PortRule) {
        viewModelScope.launch {
            ruleDao.deleteById(rule.id)
            showMessage("已删除端口 ${rule.portLabel} 规则")
        }
    }

    fun clearLogs() {
        viewModelScope.launch {
            logDao.clearAll()
            showMessage("连接日志已清空")
        }
    }

    fun setFirewallMode(mode: FirewallMode) {
        viewModelScope.launch {
            prefs.setFirewallMode(mode)
            if (_uiState.value.firewallStatus.isRunning) {
                firewallController.stopFirewall()
                startFirewallInternal()
            }
        }
    }

    fun setDefaultPolicy(policy: DefaultPolicy) {
        viewModelScope.launch {
            prefs.setDefaultPolicy(policy)
            showMessage("默认策略已切换为：${policy.displayNameZh}")
        }
    }

    fun setRefreshInterval(seconds: Int) {
        viewModelScope.launch { prefs.setRefreshInterval(seconds) }
    }

    fun setShowSystemApps(show: Boolean) {
        viewModelScope.launch { prefs.setShowSystemApps(show) }
    }

    fun setLogAllowedConnections(logAllowed: Boolean) {
        viewModelScope.launch { prefs.setLogAllowedConnections(logAllowed) }
    }

    fun setEnableDemoFallback(enabled: Boolean) {
        viewModelScope.launch { prefs.setEnableDemoFallback(enabled) }
    }

    fun recheckRoot() {
        viewModelScope.launch {
            val granted = firewallController.refreshRootAvailability()
            showMessage(if (granted) "已检测到 Root 权限，可使用 iptables 完整模式" else "未检测到 Root 权限，已自动适配免 Root VPN 模式")
            refreshPorts()
        }
    }

    fun exportRulesJson(): String = json.encodeToString(_uiState.value.rules)

    fun importRulesJson(rawJson: String) {
        viewModelScope.launch {
            runCatching {
                val imported = json.decodeFromString<List<PortRule>>(rawJson)
                val sanitized = imported.map {
                    it.copy(
                        id = 0,
                        portStart = it.portStart.coerceIn(1, 65535),
                        portEnd = it.portEnd.coerceIn(1, 65535),
                        updatedAt = System.currentTimeMillis()
                    )
                }
                ruleDao.upsertAll(sanitized.map { PortRuleEntity.fromDomain(it) })
                showMessage("成功导入 ${sanitized.size} 条端口规则")
            }.onFailure {
                showMessage("规则 JSON 格式无效，请检查后重试")
            }
        }
    }

    fun consumeSnackbar() {
        _uiState.update { it.copy(snackbarMessage = null) }
    }

    private fun showMessage(msg: String) {
        _uiState.update { it.copy(snackbarMessage = msg) }
    }

    private fun applyPortFilters(
        ports: List<PortUsageInfo>,
        query: String,
        filter: PortFilter,
        showSystemApps: Boolean
    ): List<PortUsageInfo> {
        val q = query.trim().lowercase()
        return ports.asSequence()
            .filter { showSystemApps || !it.isSystemApp }
            .filter { port ->
                when (filter) {
                    PortFilter.ALL -> true
                    PortFilter.LISTENING -> port.isListening
                    PortFilter.ESTABLISHED -> port.state == ConnectionState.ESTABLISHED
                    PortFilter.BLOCKED -> port.isBlocked
                    PortFilter.TCP -> port.protocol.baseProtocol == Protocol.TCP
                    PortFilter.UDP -> port.protocol.baseProtocol == Protocol.UDP
                    PortFilter.HIGH_RISK -> port.wellKnownInfo?.riskLevel == RiskLevel.HIGH ||
                        port.wellKnownInfo?.riskLevel == RiskLevel.CAUTION
                }
            }
            .filter { port ->
                if (q.isEmpty()) {
                    true
                } else {
                    port.localPort.toString().contains(q) ||
                        port.remotePort.toString().contains(q) ||
                        port.appName.lowercase().contains(q) ||
                        port.packageName.lowercase().contains(q) ||
                        port.processName.lowercase().contains(q) ||
                        port.localAddress.lowercase().contains(q) ||
                        port.remoteAddress.lowercase().contains(q) ||
                        (port.wellKnownInfo?.serviceName?.lowercase()?.contains(q) == true)
                }
            }
            .toList()
    }

    private fun applyLogFilter(logs: List<TrafficLogEntry>, filter: LogFilter): List<TrafficLogEntry> {
        return when (filter) {
            LogFilter.ALL -> logs
            LogFilter.BLOCKED -> logs.filter { it.action == RuleAction.BLOCK }
            LogFilter.ALLOWED -> logs.filter { it.action == RuleAction.ALLOW }
        }
    }
}
