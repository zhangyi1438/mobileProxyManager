package com.portguard.app.core.scanner

import com.portguard.app.model.PortDataSource
import com.portguard.app.model.PortUsageInfo
import com.portguard.app.model.Protocol
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.File

class RootPortInspector {

    /**
     * Collects full system sockets using Root privileges:
     * 1) Tries `ss -tulnape` first for rich process + PID + UID metadata.
     * 2) Supplements/falls back to reading `/proc/net/{tcp,tcp6,udp,udp6}` with inode->PID mapping.
     */
    suspend fun inspectWithRoot(): List<PortUsageInfo> = withContext(Dispatchers.IO) {
        val ssResult = RootShell.execRoot("ss -tulnape 2>/dev/null || ss -tulnap 2>/dev/null", timeoutSeconds = 6)
        if (ssResult.isSuccess && ssResult.stdout.isNotBlank()) {
            val parsed = ProcNetParser.parseSsOutput(ssResult.stdout)
            if (parsed.isNotEmpty()) {
                return@withContext parsed
            }
        }

        // Fallback to /proc/net/* via su + inode->pid map
        val inodeMap = collectInodeToProcessMapWithRoot()
        val combined = mutableListOf<PortUsageInfo>()
        val targets = listOf(
            "/proc/net/tcp" to Protocol.TCP,
            "/proc/net/tcp6" to Protocol.TCP6,
            "/proc/net/udp" to Protocol.UDP,
            "/proc/net/udp6" to Protocol.UDP6
        )
        for ((path, proto) in targets) {
            val res = RootShell.execRoot("cat $path 2>/dev/null", timeoutSeconds = 4)
            if (res.isSuccess && res.stdout.isNotBlank()) {
                combined += ProcNetParser.parseProcNet(
                    content = res.stdout,
                    protocol = proto,
                    source = PortDataSource.ROOT_SS,
                    inodeToProcess = inodeMap
                )
            }
        }
        combined
    }

    /**
     * Best-effort non-root read of `/proc/net/{tcp,tcp6,udp,udp6}`.
     * Works on Android 8-9 and certain custom ROMs; blocked by SELinux on Android 10+.
     */
    suspend fun inspectProcNetNonRoot(): List<PortUsageInfo> = withContext(Dispatchers.IO) {
        val combined = mutableListOf<PortUsageInfo>()
        val targets = listOf(
            "/proc/net/tcp" to Protocol.TCP,
            "/proc/net/tcp6" to Protocol.TCP6,
            "/proc/net/udp" to Protocol.UDP,
            "/proc/net/udp6" to Protocol.UDP6
        )
        for ((path, proto) in targets) {
            val file = File(path)
            if (!file.exists() || !file.canRead()) continue
            val text = runCatching { file.readText() }.getOrNull() ?: continue
            if (text.isNotBlank()) {
                combined += ProcNetParser.parseProcNet(
                    content = text,
                    protocol = proto,
                    source = PortDataSource.PROC_NET
                )
            }
        }
        combined
    }

    private suspend fun collectInodeToProcessMapWithRoot(): Map<Long, Pair<Int, String>> {
        // Maps socket:[inode] -> (pid, comm)
        val cmd = """
            for p in /proc/[0-9]*; do
              pid=${'$'}{p#/proc/}
              comm=${'$'}(cat "${'$'}p/comm" 2>/dev/null)
              for fd in "${'$'}p"/fd/*; do
                target=${'$'}(readlink "${'$'}fd" 2>/dev/null)
                case "${'$'}target" in
                  socket:\[*\]) echo "${'$'}target ${'$'}pid ${'$'}comm" ;;
                esac
              done
            done
        """.trimIndent()
        val res = RootShell.execRoot(cmd, timeoutSeconds = 6)
        if (!res.isSuccess || res.stdout.isBlank()) return emptyMap()

        val map = HashMap<Long, Pair<Int, String>>()
        for (line in res.stdout.lineSequence()) {
            val match = SOCKET_INODE_LINE.find(line) ?: continue
            val inode = match.groupValues[1].toLongOrNull() ?: continue
            val pid = match.groupValues[2].toIntOrNull() ?: continue
            val comm = match.groupValues[3].trim()
            map[inode] = pid to comm
        }
        return map
    }

    private val SOCKET_INODE_LINE = Regex("""socket:\[(\d+)\]\s+(\d+)\s*(.*)""")
}
