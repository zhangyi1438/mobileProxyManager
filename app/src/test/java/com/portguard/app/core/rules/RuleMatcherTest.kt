package com.portguard.app.core.rules

import com.portguard.app.model.DefaultPolicy
import com.portguard.app.model.PortRule
import com.portguard.app.model.Protocol
import com.portguard.app.model.RuleAction
import com.portguard.app.model.RuleDirection
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class RuleMatcherTest {

    @Test
    fun evaluate_respectsDefaultPolicyWhenNoRuleMatches() {
        val allowResult = RuleMatcher.evaluate(
            localPort = 52000,
            remotePort = 443,
            protocol = Protocol.TCP,
            direction = RuleDirection.OUTBOUND,
            packageName = "com.android.chrome",
            rules = emptyList(),
            defaultPolicy = DefaultPolicy.ALLOW_ALL
        )
        assertEquals(RuleAction.ALLOW, allowResult.action)
        assertNull(allowResult.matchedRule)

        val blockResult = RuleMatcher.evaluate(
            localPort = 52000,
            remotePort = 443,
            protocol = Protocol.TCP,
            direction = RuleDirection.OUTBOUND,
            packageName = "com.android.chrome",
            rules = emptyList(),
            defaultPolicy = DefaultPolicy.BLOCK_ALL
        )
        assertEquals(RuleAction.BLOCK, blockResult.action)
        assertNull(blockResult.matchedRule)
    }

    @Test
    fun evaluate_prefersSpecificPackageAndExactPortOverRange() {
        val rangeBlock = PortRule(
            id = 1,
            portStart = 8000,
            portEnd = 8100,
            protocol = Protocol.ALL,
            direction = RuleDirection.BOTH,
            action = RuleAction.BLOCK,
            enabled = true
        )
        val exactAllowForApp = PortRule(
            id = 2,
            portStart = 8080,
            portEnd = 8080,
            protocol = Protocol.TCP,
            direction = RuleDirection.OUTBOUND,
            action = RuleAction.ALLOW,
            enabled = true,
            packageName = "com.example.dev"
        )

        val resForApp = RuleMatcher.evaluate(
            localPort = 49152,
            remotePort = 8080,
            protocol = Protocol.TCP6,
            direction = RuleDirection.OUTBOUND,
            packageName = "com.example.dev",
            rules = listOf(rangeBlock, exactAllowForApp),
            defaultPolicy = DefaultPolicy.ALLOW_ALL
        )
        assertEquals(RuleAction.ALLOW, resForApp.action)
        assertEquals(2L, resForApp.matchedRule?.id)

        val resForOtherApp = RuleMatcher.evaluate(
            localPort = 49152,
            remotePort = 8080,
            protocol = Protocol.TCP,
            direction = RuleDirection.OUTBOUND,
            packageName = "com.other.app",
            rules = listOf(rangeBlock, exactAllowForApp),
            defaultPolicy = DefaultPolicy.ALLOW_ALL
        )
        assertEquals(RuleAction.BLOCK, resForOtherApp.action)
        assertEquals(1L, resForOtherApp.matchedRule?.id)
    }

    @Test
    fun evaluate_ignoresDisabledRules() {
        val disabledBlock = PortRule(
            id = 10,
            portStart = 5555,
            portEnd = 5555,
            protocol = Protocol.TCP,
            direction = RuleDirection.INBOUND,
            action = RuleAction.BLOCK,
            enabled = false
        )

        val res = RuleMatcher.evaluate(
            localPort = 5555,
            remotePort = 0,
            protocol = Protocol.TCP,
            direction = RuleDirection.INBOUND,
            packageName = null,
            rules = listOf(disabledBlock),
            defaultPolicy = DefaultPolicy.ALLOW_ALL
        )
        assertEquals(RuleAction.ALLOW, res.action)
        assertNull(res.matchedRule)
    }
}
