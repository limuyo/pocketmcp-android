package cc.limuyo.pocketmcp.service

import android.content.Context
import java.io.BufferedReader
import java.io.File
import java.io.InputStreamReader
import java.net.Inet4Address
import java.net.InetAddress
import java.security.KeyStore
import java.security.cert.X509Certificate
import java.util.Base64
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.atomic.AtomicReference

/**
 * Manages the bundled ARM64 cloudflared binary packaged as libcloudflared.so
 * inside nativeLibraryDir (bypassing Android 10+ noexec restrictions via extractNativeLibs="true").
 *
 * Android-specific hardening:
 * 1. Resolves live Cloudflare edge IPv4 addresses via Android's native DNS (filtering Fake-IP
 *    198.18.0.0/15) with official edge fallbacks, passing --edge <ip>:7844 before `run` so Go's
 *    pure-Go resolver never fails trying to query [::1]:53 for SRV records (Android lacks
 *    /etc/resolv.conf).
 * 2. Exports Android's trusted AndroidCAStore certificates to filesDir/android-cacerts.pem and
 *    passes SSL_CERT_FILE so the Linux Go binary never fails with x509 unknown authority.
 */
class CloudflaredManager(
    private val context: Context,
    private val onStatusChanged: (connected: Boolean, haConnections: Int) -> Unit,
    private val onLog: (String) -> Unit,
) {
    companion object {
        private const val BINARY_NAME = "libcloudflared.so"
        private const val CA_BUNDLE_NAME = "android-cacerts.pem"
        const val TARGET_HA_CONNECTIONS = 4
        private val BACKOFF_STEPS_MS = longArrayOf(1_000L, 2_000L, 4_000L, 10_000L)
        private const val FAST_RECONNECT_DEBOUNCE_MS = 1_500L
        private const val GRACEFUL_SHUTDOWN_WAIT_MS = 2_000L
        private const val EDGE_PORT = 7844
        private val CONN_INDEX_REGEX = Regex("""connIndex=(\d+)""")
        private val TOKEN_EXTRACT_REGEX = Regex("""eyJ[A-Za-z0-9_-]{20,}=*""")

        // Official Cloudflare Tunnel edge IPv4 range (198.41.192.0/19) fallback addresses
        private val FALLBACK_EDGE_ADDRS = listOf(
            "198.41.192.47:$EDGE_PORT",
            "198.41.200.43:$EDGE_PORT",
            "198.41.192.7:$EDGE_PORT",
            "198.41.200.13:$EDGE_PORT",
            "198.41.192.227:$EDGE_PORT",
            "198.41.200.193:$EDGE_PORT",
        )

        internal fun normalizeToken(raw: String): String {
            val trimmed = raw.trim()
            if (trimmed.isEmpty()) return ""
            val match = TOKEN_EXTRACT_REGEX.find(trimmed)
            return match?.value ?: trimmed.replace(Regex("""\s+"""), "")
        }

        internal fun isUsablePublicEdgeIpv4(addr: InetAddress): Boolean {
            if (addr !is Inet4Address) return false
            if (addr.isAnyLocalAddress || addr.isLoopbackAddress ||
                addr.isLinkLocalAddress || addr.isSiteLocalAddress || addr.isMulticastAddress
            ) {
                return false
            }
            val b = addr.address
            val b0 = b[0].toInt() and 0xFF
            val b1 = b[1].toInt() and 0xFF
            // Exclude RFC 2544 benchmark / Clash-Surge Fake-IP range 198.18.0.0/15
            if (b0 == 198 && (b1 == 18 || b1 == 19)) return false
            // Exclude CGNAT 100.64.0.0/10
            if (b0 == 100 && b1 in 64..127) return false
            return true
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

    private fun resolveEdgeAddrs(): List<String> {
        val resolved = LinkedHashSet<String>()
        val hosts = listOf("region1.v2.argotunnel.com", "region2.v2.argotunnel.com")
        for (host in hosts) {
            try {
                val addrs = InetAddress.getAllByName(host)
                var pickedForHost = 0
                for (a in addrs) {
                    if (isUsablePublicEdgeIpv4(a)) {
                        val hostIp = a.hostAddress ?: continue
                        if (resolved.add("$hostIp:$EDGE_PORT")) {
                            pickedForHost++
                            if (pickedForHost >= 2) break
                        }
                    }
                }
            } catch (_: Exception) {
                // Fall back to official Cloudflare Tunnel edge IPv4 pool below
            }
        }
        for (fallback in FALLBACK_EDGE_ADDRS) {
            if (resolved.size >= TARGET_HA_CONNECTIONS) break
            resolved.add(fallback)
        }
        return resolved.take(TARGET_HA_CONNECTIONS)
    }

    private fun ensureAndroidCaBundle(): File? {
        val outFile = File(context.filesDir, CA_BUNDLE_NAME)
        if (outFile.isFile && outFile.length() > 16_384L) {
            return outFile
        }
        return try {
            val ks = KeyStore.getInstance("AndroidCAStore")
            ks.load(null)
            val encoder = Base64.getMimeEncoder(64, "\n".toByteArray(Charsets.US_ASCII))
            val sb = StringBuilder(262_144)
            var count = 0
            val aliases = ks.aliases()
            while (aliases.hasMoreElements()) {
                val alias = aliases.nextElement()
                val cert = ks.getCertificate(alias) as? X509Certificate ?: continue
                sb.append("-----BEGIN CERTIFICATE-----\n")
                sb.append(encoder.encodeToString(cert.encoded))
                sb.append("\n-----END CERTIFICATE-----\n")
                count++
            }
            if (count > 0) {
                val tmp = File(context.filesDir, "$CA_BUNDLE_NAME.tmp")
                tmp.writeText(sb.toString(), Charsets.US_ASCII)
                if (!tmp.renameTo(outFile)) {
                    outFile.writeText(sb.toString(), Charsets.US_ASCII)
                    tmp.delete()
                }
                outFile
            } else {
                null
            }
        } catch (_: Exception) {
            null
        }
    }

    private fun superviseLoop(binary: File, token: String) {
        var backoffIdx = 0
        val caBundle = ensureAndroidCaBundle()

        while (running.get()) {
            fastReconnectRequested.set(false)
            registeredIndices.clear()
            updateStatus(false, 0)

            var process: Process? = null
            var establishedInThisRun = false

            try {
                val edgeAddrs = resolveEdgeAddrs()
                onLog("[Tunnel] 启动 4-HA HTTP/2 边缘隧道 (节点: ${edgeAddrs.firstOrNull().orEmpty()} 等 ${edgeAddrs.size} 个)...")
                val cmd = ArrayList<String>(24).apply {
                    add(binary.absolutePath)
                    add("tunnel")
                    add("--no-autoupdate")
                    add("--loglevel")
                    add("info")
                    add("--protocol")
                    add("http2")
                    add("--edge-ip-version")
                    add("4")
                    add("--ha-connections")
                    add(TARGET_HA_CONNECTIONS.toString())
                    add("--grace-period")
                    add("5s")
                    for (edge in edgeAddrs) {
                        add("--edge")
                        add(edge)
                    }
                    add("run")
                    add("--token")
                    add(token)
                }

                val pb = ProcessBuilder(cmd)
                pb.redirectErrorStream(true)
                pb.directory(context.filesDir)
                if (caBundle != null && caBundle.isFile) {
                    pb.environment()["SSL_CERT_FILE"] = caBundle.absolutePath
                } else {
                    pb.environment()["SSL_CERT_DIR"] = "/apex/com.android.conscrypt/cacerts:/system/etc/security/cacerts"
                }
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
