package com.portguard.app.core.firewall

import android.content.Context
import android.content.pm.PackageManager
import com.portguard.app.core.scanner.RootShell
import com.portguard.app.model.DefaultPolicy
import com.portguard.app.model.PortRule
import com.portguard.app.model.Protocol
import com.portguard.app.model.RuleAction
import com.portguard.app.model.RuleDirection

/**
 * Applies port open/close rules via dedicated iptables & ip6tables chains
 * (`PORTGUARD_IN` / `PORTGUARD_OUT`) on Rooted Android devices.
 */
class RootIptablesManager(private val context: Context) {

    companion object {
        private const val CHAIN_IN = "PORTGUARD_IN"
        private const val CHAIN_OUT = "PORTGUARD_OUT"
    }

    suspend fun applyRules(
        rules: List<PortRule>,
        defaultPolicy: DefaultPolicy
    ): Result<Unit> {
        val script = buildApplyScript(rules, defaultPolicy)
        val result = RootShell.execRoot(script, timeoutSeconds = 12)
        return if (result.isSuccess) {
            Result.success(Unit)
        } else {
            Result.failure(IllegalStateException(result.stderr.ifBlank { "iptables 规则下发失败" }))
        }
    }

    suspend fun clearRules(): Result<Unit> {
        val script = buildString {
            for (bin in listOf("iptables", "ip6tables")) {
                appendLine("$bin -D INPUT -j $CHAIN_IN 2>/dev/null || true")
                appendLine("$bin -D OUTPUT -j $CHAIN_OUT 2>/dev/null || true")
                appendLine("$bin -F $CHAIN_IN 2>/dev/null || true")
                appendLine("$bin -F $CHAIN_OUT 2>/dev/null || true")
                appendLine("$bin -X $CHAIN_IN 2>/dev/null || true")
                appendLine("$bin -X $CHAIN_OUT 2>/dev/null || true")
            }
        }
        val result = RootShell.execRoot(script, timeoutSeconds = 8)
        return if (result.isSuccess) {
            Result.success(Unit)
        } else {
            Result.failure(IllegalStateException(result.stderr.ifBlank { "清理 iptables 规则失败" }))
        }
    }

    internal fun buildApplyScript(
        rules: List<PortRule>,
        defaultPolicy: DefaultPolicy
    ): String {
        val enabledRules = rules.filter { it.enabled }
        return buildString {
            for (bin in listOf("iptables", "ip6tables")) {
                // Ensure chains exist and are clean
                appendLine("$bin -N $CHAIN_IN 2>/dev/null || true")
                appendLine("$bin -N $CHAIN_OUT 2>/dev/null || true")
                appendLine("$bin -F $CHAIN_IN")
                appendLine("$bin -F $CHAIN_OUT")

                // Hook into INPUT & OUTPUT exactly once
                appendLine("$bin -C INPUT -j $CHAIN_IN 2>/dev/null || $bin -I INPUT 1 -j $CHAIN_IN")
                appendLine("$bin -C OUTPUT -j $CHAIN_OUT 2>/dev/null || $bin -I OUTPUT 1 -j $CHAIN_OUT")

                // Keep loopback and established flows safe
                appendLine("$bin -A $CHAIN_IN -i lo -j ACCEPT")
                appendLine("$bin -A $CHAIN_OUT -o lo -j ACCEPT")

                // Apply explicit rules (specific ALLOW/BLOCK)
                for (rule in enabledRules) {
                    val protos = when (rule.protocol) {
                        Protocol.TCP, Protocol.TCP6 -> listOf("tcp")
                        Protocol.UDP, Protocol.UDP6 -> listOf("udp")
                        Protocol.ALL -> listOf("tcp", "udp")
                    }
                    val portSpec = if (rule.isRange) "${rule.portStart}:${rule.portEnd}" else "${rule.portStart}"
                    val target = when (rule.action) {
                        RuleAction.ALLOW -> "ACCEPT"
                        RuleAction.BLOCK -> "DROP"
                    }
                    val ownerClause = resolveUidOwnerClause(rule.packageName)

                    for (proto in protos) {
                        if (rule.direction == RuleDirection.INBOUND || rule.direction == RuleDirection.BOTH) {
                            appendLine("$bin -A $CHAIN_IN -p $proto --dport $portSpec -j $target")
                        }
                        if (rule.direction == RuleDirection.OUTBOUND || rule.direction == RuleDirection.BOTH) {
                            appendLine("$bin -A $CHAIN_OUT -p $proto --dport $portSpec$ownerClause -j $target")
                        }
                    }
                }

                // Default whitelist drop if BLOCK_ALL selected
                if (defaultPolicy == DefaultPolicy.BLOCK_ALL) {
                    appendLine("$bin -A $CHAIN_IN -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT 2>/dev/null || true")
                    appendLine("$bin -A $CHAIN_IN -j DROP")
                    appendLine("$bin -A $CHAIN_OUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT 2>/dev/null || true")
                    appendLine("$bin -A $CHAIN_OUT -p udp --dport 53 -j ACCEPT")
                    appendLine("$bin -A $CHAIN_OUT -j DROP")
                }
            }
        }
    }

    private fun resolveUidOwnerClause(packageName: String?): String {
        if (packageName.isNullOrBlank()) return ""
        val uid = runCatching {
            @Suppress("DEPRECATION")
            context.packageManager.getApplicationInfo(packageName, PackageManager.GET_META_DATA).uid
        }.getOrNull() ?: return ""
        return " -m owner --uid-owner $uid"
    }
}
