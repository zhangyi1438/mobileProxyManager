package com.portguard.app.ui.components

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Block
import androidx.compose.material.icons.rounded.CheckCircle
import androidx.compose.material.icons.rounded.ContentCopy
import androidx.compose.material.icons.rounded.Tune
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.rememberModalBottomSheetState
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.portguard.app.model.PortUsageInfo
import com.portguard.app.model.RiskLevel
import com.portguard.app.ui.theme.GuardAmber
import com.portguard.app.ui.theme.GuardGreen
import com.portguard.app.ui.theme.GuardRed

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun PortDetailSheet(
    port: PortUsageInfo,
    onDismiss: () -> Unit,
    onToggleOpenState: (PortUsageInfo) -> Unit,
    onCreateCustomRule: (PortUsageInfo) -> Unit,
    onCopied: () -> Unit
) {
    val sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true)
    val context = LocalContext.current
    val wellKnown = port.wellKnownInfo

    ModalBottomSheet(
        onDismissRequest = onDismiss,
        sheetState = sheetState,
        shape = RoundedCornerShape(topStart = 24.dp, topEnd = 24.dp)
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .verticalScroll(rememberScrollState())
                .padding(horizontal = 20.dp)
                .padding(bottom = 28.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            // Header
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        text = "端口 ${port.displayPort} 使用详情",
                        style = MaterialTheme.typography.headlineSmall,
                        fontWeight = FontWeight.Bold
                    )
                    if (wellKnown != null) {
                        Text(
                            text = "${wellKnown.serviceName} · ${wellKnown.descriptionZh}",
                            style = MaterialTheme.typography.bodyMedium,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                }
                StatusBadge(
                    text = if (port.isBlocked) "已关闭/拦截" else "已开放放行",
                    color = if (port.isBlocked) GuardRed else GuardGreen
                )
            }

            if (wellKnown != null && wellKnown.riskLevel != RiskLevel.SAFE) {
                val riskColor = if (wellKnown.riskLevel == RiskLevel.HIGH) GuardRed else GuardAmber
                Surface(
                    color = riskColor.copy(alpha = 0.12f),
                    shape = RoundedCornerShape(12.dp),
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Text(
                        text = "安全提示：${wellKnown.riskLevel.displayNameZh}端口 (${wellKnown.serviceName}) — ${wellKnown.descriptionZh}",
                        style = MaterialTheme.typography.bodySmall,
                        color = riskColor,
                        fontWeight = FontWeight.Medium,
                        modifier = Modifier.padding(12.dp)
                    )
                }
            }

            HorizontalDivider()

            // Network Tuple Details
            SectionHeader("网络套接字详情")
            DetailRow("协议类型", port.protocol.displayName)
            DetailRow("连接状态", "${port.state.labelZh} (${port.state.label})")
            DetailRow("本地端点", "${port.localAddress}:${port.localPort}", monospace = true)
            DetailRow(
                "远端端点",
                if (port.remotePort > 0) "${port.remoteAddress}:${port.remotePort}" else "任意/监听 (*:0)",
                monospace = true
            )
            DetailRow("数据来源", port.source.displayNameZh)

            HorizontalDivider()

            // Process & Application Details
            SectionHeader("进程与应用归属")
            DetailRow("应用名称", port.appName.ifBlank { "未知" })
            DetailRow("包名", port.packageName.ifBlank { "无 / 系统内核" }, monospace = true)
            DetailRow("进程名", port.processName.ifBlank { "未采集（需 Root）" }, monospace = true)
            DetailRow("PID / UID", "PID: ${if (port.pid > 0) port.pid else "-"}   UID: ${if (port.uid >= 0) port.uid else "-"}")
            if (port.inode > 0) {
                DetailRow("Socket Inode", port.inode.toString(), monospace = true)
            }
            DetailRow("应用类型", if (port.isSystemApp) "系统应用 / 服务" else "用户安装应用")

            HorizontalDivider()

            // Traffic Statistics
            SectionHeader("流量与活跃度")
            DetailRow("已发送流量", Formatters.formatBytes(port.bytesSent))
            DetailRow("已接收流量", Formatters.formatBytes(port.bytesReceived))
            DetailRow("数据包计数", "${port.packetCount} 包")
            DetailRow("最近活跃时间", Formatters.formatDateTime(port.lastSeenAt))
            DetailRow(
                "规则命中",
                if (port.matchedRuleId != null) "规则 #${port.matchedRuleId} (${port.effectiveAction.displayNameZh})"
                else "遵循全局默认策略 (${port.effectiveAction.displayNameZh})"
            )

            Spacer(modifier = Modifier.height(6.dp))

            // Primary Action: Open / Close Port
            Button(
                onClick = { onToggleOpenState(port) },
                modifier = Modifier.fillMaxWidth(),
                shape = RoundedCornerShape(14.dp),
                colors = ButtonDefaults.buttonColors(
                    containerColor = if (port.isBlocked) GuardGreen else GuardRed
                )
            ) {
                Icon(
                    imageVector = if (port.isBlocked) Icons.Rounded.CheckCircle else Icons.Rounded.Block,
                    contentDescription = null
                )
                Spacer(modifier = Modifier.width(8.dp))
                Text(
                    text = if (port.isBlocked) "立即开放端口 ${port.displayPort}" else "立即关闭（拦截）端口 ${port.displayPort}",
                    fontWeight = FontWeight.SemiBold
                )
            }

            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                OutlinedButton(
                    onClick = { onCreateCustomRule(port) },
                    modifier = Modifier.weight(1f),
                    shape = RoundedCornerShape(14.dp)
                ) {
                    Icon(Icons.Rounded.Tune, contentDescription = null)
                    Spacer(modifier = Modifier.width(6.dp))
                    Text("高级规则")
                }

                OutlinedButton(
                    onClick = {
                        copyPortDetails(context, port)
                        onCopied()
                    },
                    modifier = Modifier.weight(1f),
                    shape = RoundedCornerShape(14.dp)
                ) {
                    Icon(Icons.Rounded.ContentCopy, contentDescription = null)
                    Spacer(modifier = Modifier.width(6.dp))
                    Text("复制详情")
                }
            }
        }
    }
}

@Composable
private fun SectionHeader(title: String) {
    Text(
        text = title,
        style = MaterialTheme.typography.titleSmall,
        color = MaterialTheme.colorScheme.primary,
        fontWeight = FontWeight.SemiBold
    )
}

@Composable
private fun DetailRow(
    label: String,
    value: String,
    monospace: Boolean = false
) {
    Row(
        modifier = Modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.SpaceBetween,
        verticalAlignment = Alignment.Top
    ) {
        Text(
            text = label,
            style = MaterialTheme.typography.bodyMedium,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
            modifier = Modifier.width(104.dp)
        )
        Text(
            text = value,
            style = MaterialTheme.typography.bodyMedium,
            fontFamily = if (monospace) FontFamily.Monospace else FontFamily.Default,
            fontWeight = FontWeight.Medium,
            modifier = Modifier.weight(1f)
        )
    }
}

@Composable
fun StatusBadge(
    text: String,
    color: androidx.compose.ui.graphics.Color
) {
    Surface(
        color = color.copy(alpha = 0.14f),
        shape = RoundedCornerShape(999.dp)
    ) {
        Text(
            text = text,
            color = color,
            style = MaterialTheme.typography.labelMedium,
            fontWeight = FontWeight.SemiBold,
            modifier = Modifier.padding(horizontal = 10.dp, vertical = 4.dp)
        )
    }
}

private fun copyPortDetails(context: Context, port: PortUsageInfo) {
    val summary = buildString {
        appendLine("PortGuard 端口详情")
        appendLine("端口: ${port.displayPort} (${port.wellKnownInfo?.serviceName ?: "自定义"})")
        appendLine("协议: ${port.protocol.displayName} | 状态: ${port.state.labelZh} (${port.state.label})")
        appendLine("本地: ${port.localAddress}:${port.localPort}")
        appendLine("远端: ${port.remoteAddress}:${port.remotePort}")
        appendLine("应用: ${port.appName} (${port.packageName})")
        appendLine("进程: ${port.processName} | PID=${port.pid} | UID=${port.uid}")
        appendLine("流量: 发 ${Formatters.formatBytes(port.bytesSent)} / 收 ${Formatters.formatBytes(port.bytesReceived)} (${port.packetCount} 包)")
        appendLine("策略: ${port.effectiveAction.displayNameZh}")
    }
    val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
    cm.setPrimaryClip(ClipData.newPlainText("PortDetails", summary))
}
