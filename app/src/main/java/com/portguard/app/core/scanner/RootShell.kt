package com.portguard.app.core.scanner

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.BufferedReader
import java.io.File
import java.io.InputStreamReader
import java.util.concurrent.TimeUnit

data class ShellResult(
    val exitCode: Int,
    val stdout: String,
    val stderr: String
) {
    val isSuccess: Boolean get() = exitCode == 0
}

object RootShell {

    private val suBinaryPaths = listOf(
        "/system/bin/su",
        "/system/xbin/su",
        "/sbin/su",
        "/su/bin/su",
        "/magisk/.core/bin/su",
        "/data/adb/ksu/bin/su",
        "/data/adb/ap/bin/su"
    )

    fun hasSuBinary(): Boolean = suBinaryPaths.any { File(it).exists() }

    suspend fun isRootGranted(): Boolean = withContext(Dispatchers.IO) {
        val result = execRoot("id", timeoutSeconds = 4)
        result.isSuccess && result.stdout.contains("uid=0")
    }

    suspend fun execRoot(command: String, timeoutSeconds: Long = 8): ShellResult =
        withContext(Dispatchers.IO) {
            runCatching {
                val process = ProcessBuilder("su", "-c", command).start()
                val stdoutBuilder = StringBuilder()
                val stderrBuilder = StringBuilder()

                val outThread = Thread {
                    BufferedReader(InputStreamReader(process.inputStream)).use { reader ->
                        var line: String?
                        while (reader.readLine().also { line = it } != null) {
                            stdoutBuilder.append(line).append('\n')
                        }
                    }
                }
                val errThread = Thread {
                    BufferedReader(InputStreamReader(process.errorStream)).use { reader ->
                        var line: String?
                        while (reader.readLine().also { line = it } != null) {
                            stderrBuilder.append(line).append('\n')
                        }
                    }
                }
                outThread.start()
                errThread.start()

                val finished = process.waitFor(timeoutSeconds, TimeUnit.SECONDS)
                if (!finished) {
                    process.destroyForcibly()
                    return@withContext ShellResult(-1, stdoutBuilder.toString(), "Command timed out")
                }
                outThread.join(1000)
                errThread.join(1000)
                ShellResult(
                    exitCode = process.exitValue(),
                    stdout = stdoutBuilder.toString().trimEnd(),
                    stderr = stderrBuilder.toString().trimEnd()
                )
            }.getOrElse { ex ->
                ShellResult(-1, "", ex.message ?: "Root execution failed")
            }
        }
}
