package cc.limuyo.pocketmcp.service

import android.content.Context
import java.io.BufferedReader
import java.io.File
import java.io.InputStreamReader
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.atomic.AtomicReference

/**
 * Manages the bundled ARM64 cloudflared binary packaged as libcloudflared.so
 * inside nativeLibraryDir (bypassing Android 10+ noexec restrictions via extractNativeLibs="true").
 * Runs 4-HA HTTP/2 connections with fast exponential backoff, network-switch rapid reconnect,
 * explicit DNS resolvers (Android lacks /etc/resolv.conf), and clean graceful shutdown.
 */
class CloudflaredManager(
    private val context: Context,
    private val onStatusChanged: (connected: Boolean, haConnections: Int) -> Unit,
    private val onLog: (String) -> Unit,
) {
    companion object {
        private const val BINARY_NAME = "libcloudflared.so"
        const val TARGET_HA_CONNECTIONS = 4
        private val BACKOFF_STEPS_MS = longArrayOf(1_000L, 2_000L, 4_000L, 10_000L)
        private const val FAST_RECONNECT_DEBOUNCE_MS = 1_500L
        private const val GRACEFUL_SHUTDOWN_WAIT_MS = 2_000L
        private val CONN_INDEX_REGEX = Regex("""connIndex=(\d+)""")
        private val TOKEN_EXTRACT_REGEX = Regex("""eyJ[A-Za-z0-9_-]{20,}=*""")

        internal fun normalizeToken(raw: String): String {
            val trimmed = raw.trim()
            if (trimmed.isEmpty()) return ""
            val match = TOKEN_EXTRACT_REGEX.find(trimmed)
            return match?.value ?: trimmed.replace(Regex("""\s+"""), "")
        }
    }

    private val running = AtomicBoolean(false)
    private val connected = AtomicBoolean(false)
    private val haConnections = AtomicInteger(0)
    private val fastReconnectRequested = AtomicBoolean(false)
    private val lastFastReconnectMs = AtomicLong(0L)

    private val currentProcess = AtomicReference<Process?>(null)
    private val workerThread = AtomicReference<Thread?>(null)
    private val registeredIndices = ConcurrentHashMap.newKeySet<Int>()

    fun binaryFile(): File = File(context.applicationInfo.nativeLibraryDir, BINARY_NAME)

    fun isBinaryAvailable(): Boolean = binaryFile().exists()

    fun isConnected(): Boolean = connected.get()

    fun getHaConnections(): Int = haConnections.get()

    fun start(token: String) {
        val normalized = normalizeToken(token)
        if (normalized.isEmpty()) {
            onLog("[Tunnel] 未配置 Cloudflare Tunnel Token，跳过公网隧道启动")
            updateStatus(false, 0)
            return
        }
        if (!running.compareAndSet(false, true)) {
            onLog("[Tunnel] 隧道管理器已在运行中")
            return
        }

        val binary = binaryFile()
        if (!binary.exists()) {
            running.set(false)
            updateStatus(false, 0)
            onLog("[Tunnel] 未找到内置隧道组件 (${binary.name})，请确认已安装 ARM64 完整包")
            return
        }
        if (!binary.canExecute()) {
            binary.setExecutable(true, false)
        }

        val thread = Thread({
            superviseLoop(binary, normalized)
        }, "PocketMCP-Cloudflared")
        thread.isDaemon = true
        workerThread.set(thread)
        thread.start()
    }

    /**
     * Triggers an immediate tunnel restart when the underlying network switches (Wi-Fi <-> 5G).
     * Resets backoff to 0 and interrupts any pending sleep or stalled process.
     */
    fun triggerFastReconnect() {
        if (!running.get()) return
        val now = System.currentTimeMillis()
        val prev = lastFastReconnectMs.get()
        if (now - prev < FAST_RECONNECT_DEBOUNCE_MS) return
        if (!lastFastReconnectMs.compareAndSet(prev, now)) return

        fastReconnectRequested.set(true)
        onLog("[Tunnel] 检测到网络切换，正在触发 4-HA 极速重连")
        destroyProcessQuietly(currentProcess.getAndSet(null))
        workerThread.get()?.interrupt()
    }

    fun stop() {
        running.set(false)
        fastReconnectRequested.set(false)
        destroyProcessQuietly(currentProcess.getAndSet(null))
        val worker = workerThread.getAndSet(null)
        if (worker != null) {
            worker.interrupt()
            if (worker !== Thread.currentThread()) {
                try {
                    worker.join(GRACEFUL_SHUTDOWN_WAIT_MS)
                } catch (_: InterruptedException) {
                    Thread.currentThread().interrupt()
                }
            }
        }
        registeredIndices.clear()
        updateStatus(false, 0)
    }

    private fun superviseLoop(binary: File, token: String) {
        var backoffIdx = 0

        while (running.get()) {
            fastReconnectRequested.set(false)
            registeredIndices.clear()
            updateStatus(false, 0)

            var process: Process? = null
            var establishedInThisRun = false

            try {
                onLog("[Tunnel] 启动 4-HA HTTP/2 边缘隧道...")
                val cmd = listOf(
                    binary.absolutePath,
                    "tunnel",
                    "--no-autoupdate",
                    "--loglevel", "info",
                    "--protocol", "http2",
                    "--edge-ip-version", "4",
                    "--ha-connections", TARGET_HA_CONNECTIONS.toString(),
                    "--grace-period", "5s",
                    "run",
                    "--dns-resolver-addrs", "1.1.1.1:53",
                    "--dns-resolver-addrs", "1.0.0.1:53",
                    "--dns-resolver-addrs", "8.8.8.8:53",
                    "--token", token,
                )

                val pb = ProcessBuilder(cmd)
                pb.redirectErrorStream(true)
                pb.directory(context.filesDir)
                process = pb.start()
                currentProcess.set(process)

                BufferedReader(InputStreamReader(process.inputStream)).use { reader ->
                    var line: String?
                    while (running.get()) {
                        line = reader.readLine() ?: break
                        val trimmedLine = line.trim()
                        if (trimmedLine.isEmpty()) continue

                        if (trimmedLine.contains("Registered tunnel connection", ignoreCase = true)) {
                            val idxMatch = CONN_INDEX_REGEX.find(trimmedLine)
                            val count = if (idxMatch != null) {
                                val connIdx = idxMatch.groupValues[1].toIntOrNull()
                                if (connIdx != null) {
                                    registeredIndices.add(connIdx)
                                }
                                registeredIndices.size.coerceIn(1, TARGET_HA_CONNECTIONS)
                            } else {
                                (haConnections.get() + 1).coerceIn(1, TARGET_HA_CONNECTIONS)
                            }
                            establishedInThisRun = true
                            backoffIdx = 0
                            updateStatus(true, count)
                            onLog("[Tunnel] 通道已注册 ($count/$TARGET_HA_CONNECTIONS)")
                        } else if (trimmedLine.contains("Unregistered tunnel connection", ignoreCase = true)) {
                            val idxMatch = CONN_INDEX_REGEX.find(trimmedLine)
                            val count = if (idxMatch != null) {
                                val connIdx = idxMatch.groupValues[1].toIntOrNull()
                                if (connIdx != null) {
                                    registeredIndices.remove(connIdx)
                                }
                                registeredIndices.size.coerceIn(0, TARGET_HA_CONNECTIONS)
                            } else {
                                (haConnections.get() - 1).coerceAtLeast(0)
                            }
                            updateStatus(count > 0, count)
                            onLog("[Tunnel] 通道断开，当前活跃 ($count/$TARGET_HA_CONNECTIONS)")
                        } else if (
                            trimmedLine.contains("ERR", ignoreCase = true) ||
                            trimmedLine.contains("failed", ignoreCase = true) ||
                            trimmedLine.contains("error", ignoreCase = true)
                        ) {
                            val safeLine = sanitizeLogLine(trimmedLine, token)
                            onLog("[Tunnel] ${safeLine.take(180)}")
                        }
                    }
                }

                val exitCode = try {
                    process.waitFor()
                } catch (_: InterruptedException) {
                    -1
                }
                if (running.get() && !fastReconnectRequested.get()) {
                    onLog("[Tunnel] 隧道进程退出 (code=$exitCode)")
                }
            } catch (e: Exception) {
                if (running.get() && !fastReconnectRequested.get()) {
                    onLog("[Tunnel] 隧道运行异常: ${e.message ?: e.javaClass.simpleName}")
                }
            } finally {
                destroyProcessQuietly(process)
                currentProcess.compareAndSet(process, null)
                registeredIndices.clear()
                updateStatus(false, 0)
            }

            if (!running.get()) break

            if (fastReconnectRequested.getAndSet(false)) {
                backoffIdx = 0
                // Clear interrupt flag before next loop iteration
                Thread.interrupted()
                continue
            }

            if (establishedInThisRun) {
                backoffIdx = 0
            }

            val delayMs = BACKOFF_STEPS_MS[backoffIdx.coerceIn(0, BACKOFF_STEPS_MS.lastIndex)]
            if (backoffIdx < BACKOFF_STEPS_MS.lastIndex) {
                backoffIdx++
            }
            onLog("[Tunnel] ${delayMs / 1000} 秒后自动重连...")
            try {
                Thread.sleep(delayMs)
            } catch (_: InterruptedException) {
                if (!running.get()) break
                if (fastReconnectRequested.get()) {
                    backoffIdx = 0
                }
            }
        }
    }

    private fun sanitizeLogLine(line: String, token: String): String {
        return if (token.length >= 8) {
            line.replace(token, "[REDACTED]")
        } else {
            line
        }
    }

    private fun destroyProcessQuietly(process: Process?) {
        if (process == null) return
        try {
            if (process.isAlive) {
                process.destroy()
                if (!process.waitFor(GRACEFUL_SHUTDOWN_WAIT_MS, TimeUnit.MILLISECONDS)) {
                    process.destroyForcibly()
                    process.waitFor(500L, TimeUnit.MILLISECONDS)
                }
            }
        } catch (_: Exception) {
            try {
                if (process.isAlive) {
                    process.destroyForcibly()
                }
            } catch (_: Exception) {
            }
        } finally {
            try {
                process.inputStream.close()
            } catch (_: Exception) {
            }
            try {
                process.outputStream.close()
            } catch (_: Exception) {
            }
            try {
                process.errorStream.close()
            } catch (_: Exception) {
            }
        }
    }

    private fun updateStatus(isConnected: Boolean, count: Int) {
        val clamped = count.coerceIn(0, TARGET_HA_CONNECTIONS)
        val prevConn = connected.getAndSet(isConnected)
        val prevCount = haConnections.getAndSet(clamped)
        if (prevConn != isConnected || prevCount != clamped) {
            onStatusChanged(isConnected, clamped)
        }
    }
}
