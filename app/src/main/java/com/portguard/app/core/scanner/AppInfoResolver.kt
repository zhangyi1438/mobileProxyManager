package com.portguard.app.core.scanner

import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.net.ConnectivityManager
import android.os.Build
import android.os.Process
import android.system.OsConstants
import com.portguard.app.model.Protocol
import java.net.InetAddress
import java.net.InetSocketAddress
import java.util.concurrent.ConcurrentHashMap

data class ResolvedAppInfo(
    val uid: Int,
    val appName: String,
    val packageName: String,
    val isSystemApp: Boolean
)

class AppInfoResolver(context: Context) {

    private val appContext = context.applicationContext
    private val packageManager: PackageManager = appContext.packageManager
    private val connectivityManager: ConnectivityManager? =
        appContext.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager

    private val cache = ConcurrentHashMap<Int, ResolvedAppInfo>()

    fun resolveByUid(uid: Int): ResolvedAppInfo {
        if (uid < 0) {
            return ResolvedAppInfo(uid, "未知进程", "", true)
        }
        cache[uid]?.let { return it }

        val special = resolveSpecialUid(uid)
        if (special != null) {
            cache[uid] = special
            return special
        }

        val packages = runCatching { packageManager.getPackagesForUid(uid) }.getOrNull()
        val info = if (!packages.isNullOrEmpty()) {
            val primaryPkg = packages[0]
            val appInfo = runCatching {
                @Suppress("DEPRECATION")
                packageManager.getApplicationInfo(primaryPkg, 0)
            }.getOrNull()

            val label = appInfo?.let {
                runCatching { packageManager.getApplicationLabel(it).toString() }.getOrNull()
            } ?: primaryPkg

            val isSystem = appInfo?.let {
                (it.flags and ApplicationInfo.FLAG_SYSTEM) != 0 ||
                    (it.flags and ApplicationInfo.FLAG_UPDATED_SYSTEM_APP) != 0
            } ?: false

            ResolvedAppInfo(
                uid = uid,
                appName = label,
                packageName = primaryPkg,
                isSystemApp = isSystem
            )
        } else {
            ResolvedAppInfo(
                uid = uid,
                appName = "UID $uid",
                packageName = "uid.$uid",
                isSystemApp = uid < 10000
            )
        }

        cache[uid] = info
        return info
    }

    /**
     * Resolves the owning app UID of an active network tuple on Android 10+ (API 29+)
     * for Non-Root VpnService packet inspection.
     */
    fun resolveConnectionUid(
        protocol: Protocol,
        localIp: String,
        localPort: Int,
        remoteIp: String,
        remotePort: Int
    ): Int {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.Q) return -1
        val cm = connectivityManager ?: return -1
        val protoNum = when (protocol.baseProtocol) {
            Protocol.TCP -> OsConstants.IPPROTO_TCP
            Protocol.UDP -> OsConstants.IPPROTO_UDP
            Protocol.ALL -> return -1
            else -> return -1
        }
        return runCatching {
            val local = InetSocketAddress(InetAddress.getByName(localIp), localPort)
            val remote = InetSocketAddress(InetAddress.getByName(remoteIp), remotePort)
            val uid = cm.getConnectionOwnerUid(protoNum, local, remote)
            if (uid == Process.INVALID_UID) -1 else uid
        }.getOrDefault(-1)
    }

    fun clearCache() {
        cache.clear()
    }

    private fun resolveSpecialUid(uid: Int): ResolvedAppInfo? = when (uid) {
        0 -> ResolvedAppInfo(0, "系统内核 (root)", "android.root", true)
        1000 -> ResolvedAppInfo(1000, "Android 系统", "android", true)
        1001 -> ResolvedAppInfo(1001, "电话/基带服务", "com.android.phone", true)
        1002 -> ResolvedAppInfo(1002, "蓝牙服务", "com.android.bluetooth", true)
        1010 -> ResolvedAppInfo(1010, "Wi-Fi 服务", "android.wifi", true)
        1051 -> ResolvedAppInfo(1051, "网络守护进程 (netd)", "android.netd", true)
        2000 -> ResolvedAppInfo(2000, "ADB Shell", "com.android.shell", true)
        else -> null
    }
}
