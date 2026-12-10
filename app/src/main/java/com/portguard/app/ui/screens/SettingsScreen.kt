package com.portguard.app.ui.screens

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.RadioButton
import androidx.compose.material3.Slider
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.portguard.app.model.FirewallMode
import com.portguard.app.ui.components.StatusBadge
import com.portguard.app.ui.theme.GuardAmber
import com.portguard.app.ui.theme.GuardGreen
import com.portguard.app.ui.viewmodel.PortGuardUiState
import kotlin.math.roundToInt

@Composable
fun SettingsScreen(
    uiState: PortGuardUiState,
    onFirewallModeChange: (FirewallMode) -> Unit,
    onRecheckRoot: () -> Unit,
    onRefreshIntervalChange: (Int) -> Unit,
    onShowSystemAppsChange: (Boolean) -> Unit,
    onLogAllowedChange: (Boolean) -> Unit,
    onDemoFallbackChange: (Boolean) -> Unit,
    onExportRulesJson: () -> String,
    onImportRulesJson: (String) -> Unit,
    onShowMessage: (String) -> Unit
) {
    val context = LocalContext.current
    var showImportDialog by remember { mutableStateOf(false) }
    var importInput by remember { mutableStateOf("") }

    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(16.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp)
    ) {
        // Root Status Card
        item {
            Card(
                shape = RoundedCornerShape(18.dp),
                colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
                elevation = CardDefaults.cardElevation(defaultElevation = 1.dp),
                modifier = Modifier.fillMaxWidth()
            ) {
                Column(
                    modifier = Modifier.padding(16.dp),
                    verticalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Text(
                            text = "设备权限检测",
                            style = MaterialTheme.typography.titleMedium,
                            fontWeight = FontWeight.Bold
                        )
                        StatusBadge(
                            text = if (uiState.firewallStatus.isRootAvailable) "Root 已就绪" else "免 Root 模式",
                            color = if (uiState.firewallStatus.isRootAvailable) GuardGreen else GuardAmber
                        )
                    }
                    Text(
                        text = if (uiState.firewallStatus.isRootAvailable) {
                            "已获取 Root 权限：可直接读取完整系统监听端口、进程 PID/名称，并通过 iptables/ip6tables 精确开关入站与出站端口。"
                        } else {
                            "当前设备未授 Root 权限：将使用 Android 原生 VpnService 在本机建立本地防火墙，无需 Root 即可拦截/放行端口并追踪活跃连接与应用归属。"
                        },
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                    OutlinedButton(onClick = onRecheckRoot) {
                        Text("重新检测 Root 权限")
                    }
                }
            }
        }

        // Firewall Mode Selector
        item {
            Card(
                shape = RoundedCornerShape(18.dp),
                colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
                elevation = CardDefaults.cardElevation(defaultElevation = 1.dp),
                modifier = Modifier.fillMaxWidth()
            ) {
                Column(
                    modifier = Modifier.padding(16.dp),
                    verticalArrangement = Arrangement.spacedBy(6.dp)
                ) {
                    Text(
                        text = "端口控制引擎模式",
                        style = MaterialTheme.typography.titleMedium,
                        fontWeight = FontWeight.Bold
                    )
                    FirewallMode.entries.forEach { mode ->
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(vertical = 4.dp),
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            RadioButton(
                                selected = uiState.settings.firewallMode == mode,
                                onClick = { onFirewallModeChange(mode) }
                            )
                            Column(modifier = Modifier.weight(1f)) {
                                Text(
                                    text = mode.displayNameZh,
                                    style = MaterialTheme.typography.bodyLarge,
                                    fontWeight = FontWeight.Medium
                                )
                                Text(
                                    text = mode.descriptionZh,
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant
                                )
                            }
                        }
                    }
                }
            }
        }

        // Monitoring Preferences
        item {
            Card(
                shape = RoundedCornerShape(18.dp),
                colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
                elevation = CardDefaults.cardElevation(defaultElevation = 1.dp),
                modifier = Modifier.fillMaxWidth()
            ) {
                Column(
                    modifier = Modifier.padding(16.dp),
                    verticalArrangement = Arrangement.spacedBy(10.dp)
                ) {
                    Text(
                        text = "监控与显示设置",
                        style = MaterialTheme.typography.titleMedium,
                        fontWeight = FontWeight.Bold
                    )

                    Column {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween
                        ) {
                            Text("自动刷新周期", style = MaterialTheme.typography.bodyMedium)
                            Text(
                                "${uiState.settings.refreshIntervalSeconds} 秒",
                                fontWeight = FontWeight.SemiBold,
                                color = MaterialTheme.colorScheme.primary
                            )
                        }
                        Slider(
                            value = uiState.settings.refreshIntervalSeconds.toFloat(),
                            onValueChange = { onRefreshIntervalChange(it.roundToInt()) },
                            valueRange = 1f..15f,
                            steps = 13
                        )
                    }

                    HorizontalDivider()

                    SettingSwitchRow(
                        title = "显示系统应用与内核端口",
                        subtitle = "包含 Android 系统服务、ADB、DNS 等系统级端口",
                        checked = uiState.settings.showSystemApps,
                        onCheckedChange = onShowSystemAppsChange
                    )

                    SettingSwitchRow(
                        title = "记录放行连接日志",
                        subtitle = "默认仅记录被拦截事件，开启后同时记录放行连接",
                        checked = uiState.settings.logAllowedConnections,
                        onCheckedChange = onLogAllowedChange
                    )

                    SettingSwitchRow(
                        title = "无实时数据时显示示例端口",
                        subtitle = "便于在未开启 VPN/Root 前预览端口详情与规则交互效果",
                        checked = uiState.settings.enableDemoFallback,
                        onCheckedChange = onDemoFallbackChange
                    )
                }
            }
        }

        // Backup & Restore Rules
        item {
            Card(
                shape = RoundedCornerShape(18.dp),
                colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
                elevation = CardDefaults.cardElevation(defaultElevation = 1.dp),
                modifier = Modifier.fillMaxWidth()
            ) {
                Column(
                    modifier = Modifier.padding(16.dp),
                    verticalArrangement = Arrangement.spacedBy(10.dp)
                ) {
                    Text(
                        text = "规则备份与恢复",
                        style = MaterialTheme.typography.titleMedium,
                        fontWeight = FontWeight.Bold
                    )
                    Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                        Button(
                            onClick = {
                                val exported = onExportRulesJson()
                                val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
                                cm.setPrimaryClip(ClipData.newPlainText("PortGuardRules", exported))
                                onShowMessage("已复制全部规则 JSON 到剪贴板")
                            },
                            modifier = Modifier.weight(1f)
                        ) {
                            Text("导出规则 JSON")
                        }
                        OutlinedButton(
                            onClick = {
                                importInput = ""
                                showImportDialog = true
                            },
                            modifier = Modifier.weight(1f)
                        ) {
                            Text("导入规则 JSON")
                        }
                    }
                }
            }
        }

        item { Spacer(modifier = Modifier.height(72.dp)) }
    }

    if (showImportDialog) {
        AlertDialog(
            onDismissRequest = { showImportDialog = false },
            title = { Text("导入端口规则 JSON") },
            text = {
                OutlinedTextField(
                    value = importInput,
                    onValueChange = { importInput = it },
                    label = { Text("粘贴导出的 JSON 内容") },
                    minLines = 5,
                    maxLines = 10,
                    textStyle = MaterialTheme.typography.bodySmall.copy(fontFamily = FontFamily.Monospace),
                    modifier = Modifier.fillMaxWidth()
                )
            },
            confirmButton = {
                TextButton(
                    onClick = {
                        onImportRulesJson(importInput)
                        showImportDialog = false
                    }
                ) {
                    Text("导入")
                }
            },
            dismissButton = {
                TextButton(onClick = { showImportDialog = false }) {
                    Text("取消")
                }
            }
        )
    }
}

@Composable
private fun SettingSwitchRow(
    title: String,
    subtitle: String,
    checked: Boolean,
    onCheckedChange: (Boolean) -> Unit
) {
    Row(
        modifier = Modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.SpaceBetween,
        verticalAlignment = Alignment.CenterVertically
    ) {
        Column(modifier = Modifier.weight(1f).padding(end = 12.dp)) {
            Text(text = title, style = MaterialTheme.typography.bodyMedium, fontWeight = FontWeight.Medium)
            Text(
                text = subtitle,
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
        }
        Switch(checked = checked, onCheckedChange = onCheckedChange)
    }
}
