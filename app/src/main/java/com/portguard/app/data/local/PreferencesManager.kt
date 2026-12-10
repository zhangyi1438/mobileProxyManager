package com.portguard.app.data.local

import android.content.Context
import androidx.datastore.core.DataStore
import androidx.datastore.preferences.core.Preferences
import androidx.datastore.preferences.core.booleanPreferencesKey
import androidx.datastore.preferences.core.edit
import androidx.datastore.preferences.core.intPreferencesKey
import androidx.datastore.preferences.core.stringPreferencesKey
import androidx.datastore.preferences.preferencesDataStore
import com.portguard.app.model.DefaultPolicy
import com.portguard.app.model.FirewallMode
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.map

private val Context.dataStore: DataStore<Preferences> by preferencesDataStore(name = "portguard_settings")

data class AppSettings(
    val firewallMode: FirewallMode = FirewallMode.AUTO,
    val defaultPolicy: DefaultPolicy = DefaultPolicy.ALLOW_ALL,
    val refreshIntervalSeconds: Int = 3,
    val showSystemApps: Boolean = true,
    val logAllowedConnections: Boolean = false,
    val enableDemoFallback: Boolean = false,
    val seededDefaults: Boolean = false
)

class PreferencesManager(private val context: Context) {

    private object Keys {
        val FIREWALL_MODE = stringPreferencesKey("firewall_mode")
        val DEFAULT_POLICY = stringPreferencesKey("default_policy")
        val REFRESH_INTERVAL = intPreferencesKey("refresh_interval_seconds")
        val SHOW_SYSTEM_APPS = booleanPreferencesKey("show_system_apps")
        val LOG_ALLOWED = booleanPreferencesKey("log_allowed_connections")
        val DEMO_FALLBACK = booleanPreferencesKey("enable_demo_fallback")
        val SEEDED_DEFAULTS = booleanPreferencesKey("seeded_defaults")
    }

    val settingsFlow: Flow<AppSettings> = context.dataStore.data.map { prefs ->
        AppSettings(
            firewallMode = prefs[Keys.FIREWALL_MODE]
                ?.let { runCatching { FirewallMode.valueOf(it) }.getOrNull() }
                ?: FirewallMode.AUTO,
            defaultPolicy = prefs[Keys.DEFAULT_POLICY]
                ?.let { runCatching { DefaultPolicy.valueOf(it) }.getOrNull() }
                ?: DefaultPolicy.ALLOW_ALL,
            refreshIntervalSeconds = prefs[Keys.REFRESH_INTERVAL] ?: 3,
            showSystemApps = prefs[Keys.SHOW_SYSTEM_APPS] ?: true,
            logAllowedConnections = prefs[Keys.LOG_ALLOWED] ?: false,
            enableDemoFallback = prefs[Keys.DEMO_FALLBACK] ?: false,
            seededDefaults = prefs[Keys.SEEDED_DEFAULTS] ?: false
        )
    }

    suspend fun setFirewallMode(mode: FirewallMode) {
        context.dataStore.edit { it[Keys.FIREWALL_MODE] = mode.name }
    }

    suspend fun setDefaultPolicy(policy: DefaultPolicy) {
        context.dataStore.edit { it[Keys.DEFAULT_POLICY] = policy.name }
    }

    suspend fun setRefreshInterval(seconds: Int) {
        context.dataStore.edit { it[Keys.REFRESH_INTERVAL] = seconds.coerceIn(1, 30) }
    }

    suspend fun setShowSystemApps(show: Boolean) {
        context.dataStore.edit { it[Keys.SHOW_SYSTEM_APPS] = show }
    }

    suspend fun setLogAllowedConnections(logAllowed: Boolean) {
        context.dataStore.edit { it[Keys.LOG_ALLOWED] = logAllowed }
    }

    suspend fun setEnableDemoFallback(enabled: Boolean) {
        context.dataStore.edit { it[Keys.DEMO_FALLBACK] = enabled }
    }

    suspend fun markDefaultsSeeded() {
        context.dataStore.edit { it[Keys.SEEDED_DEFAULTS] = true }
    }
}
