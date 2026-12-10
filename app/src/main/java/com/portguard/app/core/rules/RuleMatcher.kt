package com.portguard.app.core.rules

import com.portguard.app.model.DefaultPolicy
import com.portguard.app.model.PortRule
import com.portguard.app.model.Protocol
import com.portguard.app.model.RuleAction
import com.portguard.app.model.RuleDirection

data class RuleMatchResult(
    val action: RuleAction,
    val matchedRule: PortRule?,
    val reason: String
)

object RuleMatcher {

    fun evaluate(
        localPort: Int,
        remotePort: Int,
        protocol: Protocol,
        direction: RuleDirection,
        packageName: String?,
        rules: List<PortRule>,
        defaultPolicy: DefaultPolicy
    ): RuleMatchResult {
        val candidates = rules.asSequence()
            .filter { it.enabled }
            .filter { rule -> rule.protocol.matches(protocol) }
            .filter { rule -> rule.direction.matches(direction) }
            .filter { rule ->
                rule.packageName.isNullOrBlank() ||
                    (!packageName.isNullOrBlank() && rule.packageName == packageName)
            }
            .filter { rule ->
                when (direction) {
                    RuleDirection.INBOUND -> rule.matchesPort(localPort)
                    RuleDirection.OUTBOUND -> rule.matchesPort(remotePort) || rule.matchesPort(localPort)
                    RuleDirection.BOTH -> rule.matchesPort(localPort) || (remotePort > 0 && rule.matchesPort(remotePort))
                }
            }
            .toList()

        if (candidates.isEmpty()) {
            val defaultAction = when (defaultPolicy) {
                DefaultPolicy.ALLOW_ALL -> RuleAction.ALLOW
                DefaultPolicy.BLOCK_ALL -> RuleAction.BLOCK
            }
            return RuleMatchResult(
                action = defaultAction,
                matchedRule = null,
                reason = if (defaultAction == RuleAction.ALLOW) "默认策略放行" else "默认白名单拦截"
            )
        }

        val best = candidates.maxWith(
            compareBy<PortRule>(
                { if (!it.packageName.isNullOrBlank()) 2 else 1 },
                { if (!it.isRange) 2 else 1 },
                { -(it.portEnd - it.portStart) },
                { if (it.protocol != Protocol.ALL) 2 else 1 },
                { if (it.direction != RuleDirection.BOTH) 2 else 1 },
                { if (it.action == RuleAction.BLOCK) 2 else 1 },
                { it.updatedAt }
            )
        )

        val reason = buildString {
            append("命中规则 #")
            append(best.id)
            append(" (端口 ")
            append(best.portLabel)
            if (best.note.isNotBlank()) {
                append(" · ")
                append(best.note)
            }
            append(")")
        }

        return RuleMatchResult(
            action = best.action,
            matchedRule = best,
            reason = reason
        )
    }
}
