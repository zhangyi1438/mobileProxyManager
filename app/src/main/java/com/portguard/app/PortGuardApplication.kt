package com.portguard.app

import android.app.Application
import com.portguard.app.core.firewall.FirewallController
import com.portguard.app.core.firewall.RootIptablesManager
import com.portguard.app.core.scanner.AppInfoResolver
import com.portguard.app.core.scanner.PortSnapshotRepository
import com.portguard.app.core.scanner.RootPortInspector
import com.portguard.app.data.local.AppDatabase
import com.portguard.app.data.local.PreferencesManager

class PortGuardApplication : Application() {

    lateinit var database: AppDatabase
        private set

    lateinit var preferencesManager: PreferencesManager
        private set

    lateinit var appInfoResolver: AppInfoResolver
        private set

    lateinit var portSnapshotRepository: PortSnapshotRepository
        private set

    lateinit var firewallController: FirewallController
        private set

    override fun onCreate() {
        super.onCreate()
        database = AppDatabase.getInstance(this)
        preferencesManager = PreferencesManager(this)
        appInfoResolver = AppInfoResolver(this)
        val rootInspector = RootPortInspector()
        portSnapshotRepository = PortSnapshotRepository(appInfoResolver, rootInspector)
        val rootIptablesManager = RootIptablesManager(this)
        firewallController = FirewallController(this, rootIptablesManager)
    }
}
