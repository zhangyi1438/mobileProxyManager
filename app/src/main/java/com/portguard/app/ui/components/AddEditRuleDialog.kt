package com.portguard.app.ui.components

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.AssistChip
import androidx.compose.material3.FilterChip
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.dp
import com.portguard.app.model.PortRule
import com.portguard.app.model.Protocol
import com.portguard.app.model.RuleAction
import com.portguard.app.model.RuleDirection
import com.portguard.app.model.WellKnownPorts

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun AddEditRuleDialog(
    initialRule: PortRule? = null,
    prefillPort: Int? = null,
    prefillProtocol: Protocol? = null,
    prefillPackage: String? = null,
    prefillNote: String? = null,
    onDismiss: () -> Unit,
    onSave: (PortRule) -> Unit
) {
    var portStartText by remember {
        mutableStateOf(initialRule?.portStart?.toString() ?: prefillPort?.toString() ?: "")
    }
    var portEndText by remember {
        mutableStateOf(
            if (initialRule != null && initialRule.isRange) initialRule.portEnd.toString() else ""
        )
    }
    var protocol by remember {
        mutableStateOf(initialRule?.protocol ?: prefillProtocol?.baseProtocol ?: Protocol.ALL)
    }
    var direction by remember {
        mutableStateOf(initialRule?.direction ?: RuleDirection.BOTH)
    }
    var action by remember {
        mutableStateOf(initialRule?.action ?: RuleAction.BLOCK)
    }
    var packageName by remember {
        mutableStateOf(initialRule?.packageName ?: prefillPackage ?: "")
    }
    var note by remember {
        mutableStateOf(initialRule?.note ?: prefillNote ?: "")
    }
    var errorText by remember { mutableStateOf<String?>(null) }

    AlertDialog(
        onDismissRequest = onDismiss,
        title = {
            Text(
                text = if (initialRule != null) "编辑端口规则" else "新增端口规则",
                fontWeight = FontWeight.Bold
            )
        },
        text = {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .verticalScroll(rememberScrollState()),
                verticalArrangement = Arrangement.spacedBy(12.dp)
            ) {
                // Quick preset ports
                if (initialRule == null) {
                    Text(
                        text = "常用端口快捷填入",
                        style = MaterialTheme.typography.labelMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                    FlowRow(
                        horizontalArrangement = Arrangement.spacedBy(6.dp),
                        verticalArrangement = Arrangement.spacedBy(4.dp)
                    ) {
                        WellKnownPorts.quickPresets.forEach { preset ->
                            AssistChip(
                                onClick = {
                                    portStartText = preset.port.toString()
                                    portEndText = ""
                                    if (note.isBlank()) {
                                        note = "${preset.serviceName} - ${preset.descriptionZh}"
                                    }
                                    errorText = null
                                },
                                label = { Text("${preset.port} ${preset.serviceName}") }
                            )
                        }
                    }
                }

                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedTextField(
                        value = portStartText,
                        onValueChange = {
                            portStartText = it.filter { ch -> ch.isDigit() }.take(5)
                            errorText = null
                        },
                        label = { Text("起始端口 *") },
                        placeholder = { Text("如 5555") },
                        singleLine = true,
                        keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number),
                        modifier = Modifier.weight(1f)
                    )
                    OutlinedTextField(
                        value = portEndText,
                        onValueChange = {
                            portEndText = it.filter { ch -> ch.isDigit() }.take(5)
                            errorText = null
                        },
                        label = { Text("结束端口（可选）") },
                        placeholder = { Text("范围") },
                        singleLine = true,
                        keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number),
                        modifier = Modifier.weight(1f)
                    )
                }

                if (errorText != null) {
                    Text(
                        text = errorText!!,
                        color = MaterialTheme.colorScheme.error,
                        style = MaterialTheme.typography.bodySmall
                    )
                }

                // Action
                Text("管理动作", style = MaterialTheme.typography.labelMedium)
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    RuleAction.entries.forEach { act ->
                        FilterChip(
                            selected = action == act,
                            onClick = { action = act },
                            label = { Text(act.displayNameZh) }
                        )
                    }
                }

                // Protocol
                Text("协议类型", style = MaterialTheme.typography.labelMedium)
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    listOf(Protocol.ALL, Protocol.TCP, Protocol.UDP).forEach { proto ->
                        FilterChip(
                            selected = protocol == proto,
                            onClick = { protocol = proto },
                            label = { Text(proto.displayName) }
                        )
                    }
                }

                // Direction
                Text("流量方向", style = MaterialTheme.typography.labelMedium)
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    RuleDirection.entries.forEach { dir ->
                        FilterChip(
                            selected = direction == dir,
                            onClick = { direction = dir },
                            label = { Text(dir.displayNameZh) }
                        )
                    }
                }

                OutlinedTextField(
                    value = packageName,
                    onValueChange = { packageName = it.trim() },
                    label = { Text("限定应用包名（留空表示全局生效）") },
                    placeholder = { Text("例如 com.android.chrome") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth()
                )

                OutlinedTextField(
                    value = note,
                    onValueChange = { note = it },
                    label = { Text("规则备注") },
                    placeholder = { Text("例如：关闭无线调试端口") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth()
                )
            }
        },
        confirmButton = {
            TextButton(
                onClick = {
                    val start = portStartText.toIntOrNull()
                    if (start == null || start !in 1..65535) {
                        errorText = "请输入 1 - 65535 之间的有效端口号"
                        return@TextButton
                    }
                    val end = if (portEndText.isBlank()) {
                        start
                    } else {
                        val parsedEnd = portEndText.toIntOrNull()
                        if (parsedEnd == null || parsedEnd !in 1..65535) {
                            errorText = "结束端口必须在 1 - 65535 之间"
                            return@TextButton
                        }
                        parsedEnd
                    }

                    val rule = PortRule(
                        id = initialRule?.id ?: 0L,
                        portStart = minOf(start, end),
                        portEnd = maxOf(start, end),
                        protocol = protocol,
                        direction = direction,
                        action = action,
                        enabled = initialRule?.enabled ?: true,
                        packageName = packageName.ifBlank { null },
                        note = note.trim()
                    )
                    onSave(rule)
                }
            ) {
                Text("保存", fontWeight = FontWeight.Bold)
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) {
                Text("取消")
            }
        }
    )
}
