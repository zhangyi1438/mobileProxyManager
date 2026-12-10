package com.portguard.app

import android.Manifest
import android.app.Activity
import android.content.pm.PackageManager
import android.os.Build
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.activity.viewModels
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.padding
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Add
import androidx.compose.material.icons.rounded.History
import androidx.compose.material.icons.rounded.Radar
import androidx.compose.material.icons.rounded.Rule
import androidx.compose.material.icons.rounded.Settings
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FloatingActionButton
import androidx.compose.material3.Icon
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.text.font.FontWeight
import androidx.core.content.ContextCompat
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.portguard.app.model.PortRule
import com.portguard.app.model.PortUsageInfo
import com.portguard.app.ui.components.AddEditRuleDialog
import com.portguard.app.ui.components.PortDetailSheet
import com.portguard.app.ui.screens.LogsScreen
import com.portguard.app.ui.screens.PortsScreen
import com.portguard.app.ui.screens.RulesScreen
import com.portguard.app.ui.screens.SettingsScreen
import com.portguard.app.ui.theme.PortGuardTheme
import com.portguard.app.ui.viewmodel.PortGuardViewModel

private enum class NavTab(val label: String, val icon: ImageVector) {
    PORTS("端口监控", Icons.Rounded.Radar),
    RULES("开放规则", Icons.Rounded.Rule),
    LOGS("连接日志", Icons.Rounded.History),
    SETTINGS("模式设置", Icons.Rounded.Settings)
}

class MainActivity : ComponentActivity() {

    private val viewModel: PortGuardViewModel by viewModels()

    private val vpnPermissionLauncher = registerForActivityResult(
        ActivityResultContracts.StartActivityForResult()
    ) { result ->
        viewModel.onVpnPermissionResult(result.resultCode == Activity.RESULT_OK)
    }

    private val notificationPermissionLauncher = registerForActivityResult(
        ActivityResultContracts.RequestPermission()
    ) { /* optional notification permission */ }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        requestNotificationPermissionIfNeeded()

        setContent {
            PortGuardTheme {
                PortGuardAppShell(
                    viewModel = viewModel,
                    onRequestVpnConsent = { intent ->
                        vpnPermissionLauncher.launch(intent)
                    }
                )
            }
        }
    }

    private fun requestNotificationPermissionIfNeeded() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            val granted = ContextCompat.checkSelfPermission(
                this,
                Manifest.permission.POST_NOTIFICATIONS
            ) == PackageManager.PERMISSION_GRANTED
            if (!granted) {
                notificationPermissionLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
            }
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun PortGuardAppShell(
    viewModel: PortGuardViewModel,
    onRequestVpnConsent: (android.content.Intent) -> Unit
) {
    val uiState by viewModel.uiState.collectAsStateWithLifecycle()
    val snackbarHostState = remember { SnackbarHostState() }

    var currentTab by remember { mutableStateOf(NavTab.PORTS) }
    var showRuleDialog by remember { mutableStateOf(false) }
    var editingRule by remember { mutableStateOf<PortRule?>(null) }
    var prefillFromPort by remember { mutableStateOf<PortUsageInfo?>(null) }
    var localSnackbarMessage by remember { mutableStateOf<String?>(null) }

    LaunchedEffect(uiState.pendingVpnConsentIntent) {
        val intent = uiState.pendingVpnConsentIntent
        if (intent != null) {
            onRequestVpnConsent(intent)
        }
    }

    LaunchedEffect(uiState.snackbarMessage) {
        val msg = uiState.snackbarMessage
        if (msg != null) {
            snackbarHostState.showSnackbar(msg)
            viewModel.consumeSnackbar()
        }
    }

    LaunchedEffect(localSnackbarMessage) {
        val msg = localSnackbarMessage
        if (msg != null) {
            snackbarHostState.showSnackbar(msg)
            localSnackbarMessage = null
        }
    }

    Scaffold(
        topBar = {
            TopAppBar(
                title = {
                    Text(
                        text = when (currentTab) {
                            NavTab.PORTS -> "端口卫士 · 端口监控"
                            NavTab.RULES -> "端口开放规则管理"
                            NavTab.LOGS -> "端口连接与拦截日志"
                            NavTab.SETTINGS -> "运行模式与设置"
                        },
                        fontWeight = FontWeight.Bold
                    )
                }
            )
        },
        snackbarHost = { SnackbarHost(snackbarHostState) },
        floatingActionButton = {
            if (currentTab == NavTab.PORTS || currentTab == NavTab.RULES) {
                FloatingActionButton(
                    onClick = {
                        editingRule = null
                        prefillFromPort = null
                        showRuleDialog = true
                    }
                ) {
                    Icon(Icons.Rounded.Add, contentDescription = "新增端口规则")
                }
            }
        },
        bottomBar = {
            NavigationBar {
                NavTab.entries.forEach { tab ->
                    NavigationBarItem(
                        selected = currentTab == tab,
                        onClick = { currentTab = tab },
                        icon = { Icon(tab.icon, contentDescription = tab.label) },
                        label = { Text(tab.label) }
                    )
                }
            }
        }
    ) { innerPadding ->
        Box(modifier = Modifier.padding(innerPadding)) {
            when (currentTab) {
                NavTab.PORTS -> PortsScreen(
                    uiState = uiState,
                    onToggleFirewall = viewModel::toggleFirewall,
                    onRefresh = { viewModel.refreshPorts(silent = false) },
                    onSearchChange = viewModel::updateSearchQuery,
                    onSelectFilter = viewModel::selectPortFilter,
                    onPortClick = viewModel::openPortDetail,
                    onQuickTogglePort = viewModel::togglePortOpenState,
                    onEnableDemoData = { viewModel.setEnableDemoFallback(true) }
                )
                NavTab.RULES -> RulesScreen(
                    uiState = uiState,
                    onDefaultPolicyChange = viewModel::setDefaultPolicy,
                    onToggleRuleEnabled = viewModel::toggleRuleEnabled,
                    onEditRule = { rule ->
                        editingRule = rule
                        prefillFromPort = null
                        showRuleDialog = true
                    },
                    onDeleteRule = viewModel::deleteRule
                )
                NavTab.LOGS -> LogsScreen(
                    uiState = uiState,
                    onSelectFilter = viewModel::selectLogFilter,
                    onClearLogs = viewModel::clearLogs
                )
                NavTab.SETTINGS -> SettingsScreen(
                    uiState = uiState,
                    onFirewallModeChange = viewModel::setFirewallMode,
                    onRecheckRoot = viewModel::recheckRoot,
                    onRefreshIntervalChange = viewModel::setRefreshInterval,
                    onShowSystemAppsChange = viewModel::setShowSystemApps,
                    onLogAllowedChange = viewModel::setLogAllowedConnections,
                    onDemoFallbackChange = viewModel::setEnableDemoFallback,
                    onExportRulesJson = viewModel::exportRulesJson,
                    onImportRulesJson = viewModel::importRulesJson,
                    onShowMessage = { localSnackbarMessage = it }
                )
            }
        }
    }

    // Port Usage Detail Bottom Sheet
    val detailPort = uiState.selectedPortDetail
    if (detailPort != null) {
        PortDetailSheet(
            port = detailPort,
            onDismiss = viewModel::closePortDetail,
            onToggleOpenState = viewModel::togglePortOpenState,
            onCreateCustomRule = { port ->
                viewModel.closePortDetail()
                editingRule = null
                prefillFromPort = port
                showRuleDialog = true
            },
            onCopied = {
                localSnackbarMessage = "已复制端口 ${detailPort.displayPort} 使用详情"
            }
        )
    }

    // Add / Edit Rule Dialog
    if (showRuleDialog) {
        AddEditRuleDialog(
            initialRule = editingRule,
            prefillPort = prefillFromPort?.displayPort,
            prefillProtocol = prefillFromPort?.protocol,
            prefillPackage = prefillFromPort?.packageName?.ifBlank { null },
            prefillNote = prefillFromPort?.let {
                it.wellKnownInfo?.serviceName ?: it.appName.ifBlank { null }
            },
            onDismiss = {
                showRuleDialog = false
                editingRule = null
                prefillFromPort = null
            },
            onSave = { rule ->
                viewModel.saveRule(rule)
                showRuleDialog = false
                editingRule = null
                prefillFromPort = null
            }
        )
    }
}
