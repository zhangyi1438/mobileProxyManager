package com.portguard.app.ui.screens

import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Close
import androidx.compose.material.icons.rounded.Refresh
import androidx.compose.material.icons.rounded.Search
import androidx.compose.material.icons.rounded.Security
import androidx.compose.material.icons.rounded.Shield
import androidx.compose.material.icons.rounded.Warning
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.SwitchDefaults
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.portguard.app.model.PortUsageInfo
import com.portguard.app.model.RiskLevel
import com.portguard.app.ui.components.Formatters
import com.portguard.app.ui.components.StatusBadge
import com.portguard.app.ui.theme.GuardAmber
import com.portguard.app.ui.theme.GuardGreen
import com.portguard.app.ui.theme.GuardRed
import com.portguard.app.ui.viewmodel.PortFilter
import com.portguard.app.ui.viewmodel.PortGuardUiState

@Composable
fun PortsScreen(
    uiState: PortGuardUiState,
    onToggleFirewall: () -> Unit,
    onRefresh: () -> Unit,
    onSearchChange: (String) -> Unit,
    onSelectFilter: (PortFilter) -> Unit,
    onPortClick: (PortUsageInfo) -> Unit,
    onQuickTogglePort: (PortUsageInfo) -> Unit,
    onEnableDemoData: () -> Unit
) {
    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        // Firewall Hero Card
        item {
            FirewallHeroCard(
                uiState = uiState,
                onToggleFirewall = onToggleFirewall,
                onRefresh = onRefresh
            )
        }

        // 4 Quick Metrics
        item {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                MetricTile(
                    title = "监听端口",
                    value = uiState.listeningCount.toString(),
                    accent = MaterialTheme.colorScheme.primary,
                    modifier = Modifier.weight(1f)
                )
                MetricTile(
                    title = "活跃连接",
                    value = uiState.establishedCount.toString(),
                    accent = GuardGreen,
                    modifier = Modifier.weight(1f)
                )
                MetricTile(
                    title = "已关闭拦截",
                    value = uiState.blockedPortCount.toString(),
                    accent = GuardRed,
                    modifier = Modifier.weight(1f)
                )
                MetricTile(
                    title = "拦截计数",
                    value = uiState.firewallStatus.blockedPacketsCount.toString(),
                    accent = GuardAmber,
                    modifier = Modifier.weight(1f)
                )
            }
        }

        // Search Bar
        item {
            OutlinedTextField(
                value = uiState.searchQuery,
                onValueChange = onSearchChange,
                placeholder = { Text("搜索端口号、应用名、包名、IP 或服务...") },
                leadingIcon = { Icon(Icons.Rounded.Search, contentDescription = null) },
                trailingIcon = {
                    if (uiState.searchQuery.isNotEmpty()) {
                        IconButton(onClick = { onSearchChange("") }) {
                            Icon(Icons.Rounded.Close, contentDescription = "清除")
                        }
                    }
                },
                singleLine = true,
                shape = RoundedCornerShape(14.dp),
                modifier = Modifier.fillMaxWidth()
            )
        }

        // Filter Chips
        item {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .horizontalScroll(rememberScrollState()),
                horizontalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                PortFilter.entries.forEach { filter ->
                    FilterChip(
                        selected = uiState.selectedPortFilter == filter,
                        onClick = { onSelectFilter(filter) },
                        label = { Text(filter.label) }
                    )
                }
            }
        }

        if (uiState.isRefreshing) {
            item {
                LinearProgressIndicator(modifier = Modifier.fillMaxWidth())
            }
        }

        // Empty State or Port List
        if (uiState.filteredPorts.isEmpty()) {
            item {
                EmptyPortsCard(
                    isFirewallRunning = uiState.firewallStatus.isRunning,
                    isRootAvailable = uiState.firewallStatus.isRootAvailable,
                    hasSearchOrFilter = uiState.searchQuery.isNotBlank() || uiState.selectedPortFilter != PortFilter.ALL,
                    onStartFirewall = onToggleFirewall,
                    onEnableDemoData = onEnableDemoData
                )
            }
        } else {
            items(
                items = uiState.filteredPorts,
                key = { it.id }
            ) { port ->
                PortUsageCard(
                    port = port,
                    onClick = { onPortClick(port) },
                    onToggleOpenState = { onQuickTogglePort(port) }
                )
            }
        }

        item { Spacer(modifier = Modifier.height(72.dp)) }
    }
}

@Composable
private fun FirewallHeroCard(
    uiState: PortGuardUiState,
    onToggleFirewall: () -> Unit,
    onRefresh: () -> Unit
) {
    val status = uiState.firewallStatus
    val activeColor = if (status.isRunning) GuardGreen else MaterialTheme.colorScheme.onSurfaceVariant

    Card(
        shape = RoundedCornerShape(20.dp),
        colors = CardDefaults.cardColors(
            containerColor = if (status.isRunning) {
                MaterialTheme.colorScheme.primaryContainer.copy(alpha = 0.55f)
            } else {
                MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.65f)
            }
        ),
        modifier = Modifier.fillMaxWidth()
    ) {
        Column(modifier = Modifier.padding(16.dp)) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween
            ) {
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    modifier = Modifier.weight(1f)
                ) {
                    Surface(
                        color = activeColor.copy(alpha = 0.16f),
                        shape = RoundedCornerShape(14.dp),
                        modifier = Modifier.size(46.dp)
                    ) {
                        Box(contentAlignment = Alignment.Center) {
                            Icon(
                                imageVector = if (status.isRunning) Icons.Rounded.Shield else Icons.Rounded.Security,
                                contentDescription = null,
                                tint = activeColor,
                                modifier = Modifier.size(26.dp)
                            )
                        }
                    }
                    Spacer(modifier = Modifier.width(12.dp))
                    Column {
                        Text(
                            text = if (status.isRunning) "端口防护运行中" else "端口防护未启动",
                            style = MaterialTheme.typography.titleMedium,
                            fontWeight = FontWeight.Bold
                        )
                        Text(
                            text = "引擎：${status.activeEngine.displayNameZh} · 已启用 ${status.activeRulesCount} 条规则",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                }

                Row(verticalAlignment = Alignment.CenterVertically) {
                    IconButton(onClick = onRefresh) {
                        Icon(Icons.Rounded.Refresh, contentDescription = "刷新端口")
                    }
                    Switch(
                        checked = status.isRunning,
                        onCheckedChange = { onToggleFirewall() },
                        colors = SwitchDefaults.colors(
                            checkedThumbColor = Color.White,
                            checkedTrackColor = GuardGreen
                        )
                    )
                }
            }

            if (status.lastError != null) {
                Spacer(modifier = Modifier.height(8.dp))
                Text(
                    text = status.lastError,
                    style = MaterialTheme.typography.bodySmall,
                    color = GuardRed
                )
            }
        }
    }
}

@Composable
private fun MetricTile(
    title: String,
    value: String,
    accent: Color,
    modifier: Modifier = Modifier
) {
    Card(
        shape = RoundedCornerShape(14.dp),
        colors = CardDefaults.cardColors(
            containerColor = MaterialTheme.colorScheme.surface
        ),
        elevation = CardDefaults.cardElevation(defaultElevation = 1.dp),
        modifier = modifier
    ) {
        Column(
            modifier = Modifier.padding(horizontal = 10.dp, vertical = 10.dp),
            horizontalAlignment = Alignment.CenterHorizontally
        ) {
            Text(
                text = value,
                style = MaterialTheme.typography.titleLarge,
                fontWeight = FontWeight.Bold,
                color = accent
            )
            Text(
                text = title,
                style = MaterialTheme.typography.labelSmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis
            )
        }
    }
}

@Composable
private fun PortUsageCard(
    port: PortUsageInfo,
    onClick: () -> Unit,
    onToggleOpenState: () -> Unit
) {
    val wellKnown = port.wellKnownInfo
    val isHighRisk = wellKnown?.riskLevel == RiskLevel.HIGH

    Card(
        shape = RoundedCornerShape(16.dp),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
        elevation = CardDefaults.cardElevation(defaultElevation = 1.dp),
        modifier = Modifier
            .fillMaxWidth()
            .clickable(onClick = onClick)
    ) {
        Column(
            modifier = Modifier.padding(14.dp),
            verticalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween
            ) {
                // Port Number Pill + Service Name
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    modifier = Modifier.weight(1f)
                ) {
                    Surface(
                        color = if (port.isBlocked) {
                            GuardRed.copy(alpha = 0.14f)
                        } else {
                            MaterialTheme.colorScheme.primaryContainer
                        },
                        shape = RoundedCornerShape(10.dp)
                    ) {
                        Text(
                            text = ":${port.displayPort}",
                            style = MaterialTheme.typography.titleMedium,
                            fontFamily = FontFamily.Monospace,
                            fontWeight = FontWeight.Bold,
                            color = if (port.isBlocked) GuardRed else MaterialTheme.colorScheme.primary,
                            modifier = Modifier.padding(horizontal = 10.dp, vertical = 4.dp)
                        )
                    }
                    Spacer(modifier = Modifier.width(10.dp))
                    Column(modifier = Modifier.weight(1f)) {
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            Text(
                                text = port.appName.ifBlank { "未知服务" },
                                style = MaterialTheme.typography.titleSmall,
                                fontWeight = FontWeight.SemiBold,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                                modifier = Modifier.weight(1f, fill = false)
                            )
                            if (wellKnown != null) {
                                Spacer(modifier = Modifier.width(6.dp))
                                Text(
                                    text = wellKnown.serviceName,
                                    style = MaterialTheme.typography.labelSmall,
                                    color = if (isHighRisk) GuardRed else MaterialTheme.colorScheme.primary,
                                    fontWeight = FontWeight.Medium
                                )
                            }
                            if (isHighRisk) {
                                Spacer(modifier = Modifier.width(4.dp))
                                Icon(
                                    imageVector = Icons.Rounded.Warning,
                                    contentDescription = "高风险",
                                    tint = GuardRed,
                                    modifier = Modifier.size(15.dp)
                                )
                            }
                        }
                        Text(
                            text = buildString {
                                append(port.localAddress).append(':').append(port.localPort)
                                if (port.remotePort > 0) {
                                    append(" → ").append(port.remoteAddress).append(':').append(port.remotePort)
                                } else {
                                    append(" (监听中)")
                                }
                            },
                            style = MaterialTheme.typography.bodySmall,
                            fontFamily = FontFamily.Monospace,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis
                        )
                    }
                }

                // Quick Open / Close Toggle (Checked = Port Open/Allowed, Unchecked = Port Closed/Blocked)
                Column(horizontalAlignment = Alignment.End) {
                    Switch(
                        checked = !port.isBlocked,
                        onCheckedChange = { onToggleOpenState() },
                        colors = SwitchDefaults.colors(
                            checkedTrackColor = GuardGreen,
                            uncheckedTrackColor = GuardRed.copy(alpha = 0.35f),
                            uncheckedThumbColor = GuardRed
                        )
                    )
                }
            }

            // Bottom metadata chips
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    StatusBadge(
                        text = port.protocol.displayName,
                        color = MaterialTheme.colorScheme.primary
                    )
                    StatusBadge(
                        text = port.state.labelZh,
                        color = if (port.isListening) GuardAmber else GuardGreen
                    )
                    StatusBadge(
                        text = if (port.isBlocked) "已关闭" else "已开放",
                        color = if (port.isBlocked) GuardRed else GuardGreen
                    )
                }

                val trafficSummary = if (port.bytesSent + port.bytesReceived > 0) {
                    "↑${Formatters.formatBytes(port.bytesSent)} ↓${Formatters.formatBytes(port.bytesReceived)}"
                } else if (port.pid > 0) {
                    "PID ${port.pid}"
                } else {
                    "点击查看详情"
                }
                Text(
                    text = trafficSummary,
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }
        }
    }
}

@Composable
private fun EmptyPortsCard(
    isFirewallRunning: Boolean,
    isRootAvailable: Boolean,
    hasSearchOrFilter: Boolean,
    onStartFirewall: () -> Unit,
    onEnableDemoData: () -> Unit
) {
    Card(
        shape = RoundedCornerShape(18.dp),
        colors = CardDefaults.cardColors(
            containerColor = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.5f)
        ),
        modifier = Modifier.fillMaxWidth()
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(20.dp),
            horizontalAlignment = Alignment.CenterHorizontally,
            verticalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            Text(
                text = if (hasSearchOrFilter) "没有匹配当前筛选条件的端口" else "暂未采集到活跃端口数据",
                style = MaterialTheme.typography.titleMedium,
                fontWeight = FontWeight.SemiBold
            )
            Text(
                text = if (hasSearchOrFilter) {
                    "请尝试清空搜索关键词或切换筛选标签。"
                } else if (!isRootAvailable && !isFirewallRunning) {
                    "Android 10 及以上系统在免 Root 模式下限制直接读取 /proc/net。请开启上方「端口防护开关」启动本地 VPN 实时采集端口连接，或开启示例数据预览界面。"
                } else {
                    "当前暂无活跃端口连接，设备发起网络访问或应用监听端口后将自动刷新显示。"
                },
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )

            if (!hasSearchOrFilter && !isFirewallRunning) {
                Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                    Button(onClick = onStartFirewall) {
                        Text("启动本地端口防护")
                    }
                    OutlinedButton(onClick = onEnableDemoData) {
                        Text("加载示例预览")
                    }
                }
            }
        }
    }
}
