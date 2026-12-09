package cc.limuyo.pocketmcp.service

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.PackageManager
import android.content.pm.ServiceInfo
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.Uri
import android.os.BatteryManager
import android.os.Build
import android.os.Environment
import android.os.Handler
import android.os.IBinder
import android.os.Looper
import android.os.PowerManager
import android.os.VibrationEffect
import android.os.Vibrator
import android.os.VibratorManager
import androidx.core.app.NotificationCompat
import androidx.core.content.ContextCompat
import cc.limuyo.pocketmcp.mcp.McpHttpServer
import cc.limuyo.pocketmcp.model.PairingRequest
import cc.limuyo.pocketmcp.model.PendingApproval
import cc.limuyo.pocketmcp.model.PermissionTier
import cc.limuyo.pocketmcp.model.ServiceSnapshot
import cc.limuyo.pocketmcp.security.SecurityStore
import cc.limuyo.pocketmcp.tools.ApprovalCallback
import cc.limuyo.pocketmcp.tools.DeviceBridge
import cc.limuyo.pocketmcp.tools.ToolExecutor
import cc.limuyo.pocketmcp.ui.MainActivity
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import java.io.File
import java.net.HttpURLConnection
import java.net.URL
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.ScheduledExecutorService
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference

/**
 * Foreground service hosting the local MCP HTTP/SSE server, 4-HA cloudflared tunnel,
 * network-switch fast reconnect, 15s local health watchdog, live 3-tier permission switcher,
 * 30-second phone-side approval bridge, and full 13-method DeviceBridge.
 */
class PocketMcpService : Service() {

    companion object {
        const val PUBLIC_BASE_URL = "https://mcp.limuyo.loc.cc"
        const val PUBLIC_MCP_URL = "https://mcp.limuyo.loc.cc/mcp"
        const val LOCAL_PORT = 8765

        const val ACTION_START = "cc.limuyo.pocketmcp.ACTION_START"
        const val ACTION_STOP = "cc.limuyo.pocketmcp.ACTION_STOP"
        const val ACTION_KILL_ALL = "cc.limuyo.pocketmcp.ACTION_KILL_ALL"

        private const val CHANNEL_SERVICE = "pocketmcp_service_v2"
        private const val CHANNEL_ALERTS = "pocketmcp_alerts_v2"
        private const val NOTIFICATION_ID_FOREGROUND = 2001
        private const val MAX_LOG_LINES = 160
        private const val WATCHDOG_INTERVAL_SEC = 15L

        private val _snapshot = MutableStateFlow(ServiceSnapshot())
        val snapshot: StateFlow<ServiceSnapshot> = _snapshot.asStateFlow()

        private val pendingLatches = ConcurrentHashMap<String, ApprovalLatch>()
        private val activeServiceRef = AtomicReference<PocketMcpService?>(null)
        private val alertNotificationSeq = AtomicInteger(3000)

        private data class ApprovalLatch(
            val latch: CountDownLatch = CountDownLatch(1),
            val approved: AtomicBoolean = AtomicBoolean(false),
        )

        fun syncFromStore(context: Context) {
            val store = SecurityStore.create(context.applicationContext)
            val savedTier = store.getPermissionTier()
            _snapshot.update { it.copy(tier = savedTier) }
        }

        fun startService(context: Context) {
            val intent = Intent(context, PocketMcpService::class.java).apply {
                action = ACTION_START
            }
            ContextCompat.startForegroundService(context, intent)
        }

        fun stopService(context: Context) {
            val intent = Intent(context, PocketMcpService::class.java).apply {
                action = ACTION_STOP
            }
            context.startService(intent)
        }

        fun killAndRevoke(context: Context) {
            val appCtx = context.applicationContext
            val store = SecurityStore.create(appCtx)
            store.revokeAllTokens()
            rejectAllPendingApprovals()
            appendLog("[Security] 已触发紧急熔断：所有访问令牌已作废")
            activeServiceRef.get()?.stopEngineAndSelf() ?: run {
                _snapshot.update {
                    it.copy(
                        running = false,
                        tunnelConnected = false,
                        haConnections = 0,
                        activePairing = null,
                        pendingApprovals = emptyList(),
                    )
                }
            }
        }

        fun updateTier(context: Context, tier: PermissionTier) {
            val store = SecurityStore.create(context.applicationContext)
            store.savePermissionTier(tier)
            _snapshot.update { it.copy(tier = tier) }
            appendLog("[Tier] 权限档位已实时切换为 ${tier.title}")
            activeServiceRef.get()?.refreshForegroundNotification()
        }

        fun resolveApproval(id: String, approved: Boolean) {
            val entry = pendingLatches.remove(id)
            if (entry != null) {
                entry.approved.set(approved)
                entry.latch.countDown()
            }
            _snapshot.update { cur ->
                cur.copy(pendingApprovals = cur.pendingApprovals.filterNot { it.id == id })
            }
            appendLog("[Approval] 审核操作已完成: ${if (approved) "允许" else "拒绝"}")
        }

        fun triggerTunnelReconnect() {
            activeServiceRef.get()?.cloudflaredManager?.triggerFastReconnect()
        }

        fun clearLogs() {
            _snapshot.update { it.copy(recentLogs = emptyList()) }
        }

        fun appendLog(message: String) {
            val ts = SimpleDateFormat("HH:mm:ss", Locale.US).format(Date())
            val line = "[$ts] $message"
            _snapshot.update { cur ->
                val updated = (cur.recentLogs + line).takeLast(MAX_LOG_LINES)
                cur.copy(recentLogs = updated)
            }
        }

        private fun rejectAllPendingApprovals() {
            val keys = pendingLatches.keys.toList()
            for (k in keys) {
                val entry = pendingLatches.remove(k)
                entry?.approved?.set(false)
                entry?.latch?.countDown()
            }
            _snapshot.update { it.copy(pendingApprovals = emptyList()) }
        }
    }

    private val mainHandler = Handler(Looper.getMainLooper())
    private val engineRunning = AtomicBoolean(false)
    private val consecutiveHealthFailures = AtomicInteger(0)

    private lateinit var securityStore: SecurityStore
    private lateinit var toolExecutor: ToolExecutor

    @Volatile
    private var mcpServer: McpHttpServer? = null

    @Volatile
    private var cloudflaredManager: CloudflaredManager? = null

    @Volatile
    private var wakeLock: PowerManager.WakeLock? = null

    @Volatile
    private var watchdogExecutor: ScheduledExecutorService? = null

    @Volatile
    private var networkCallback: ConnectivityManager.NetworkCallback? = null

    @Volatile
    private var activeNetworkHandle: Long = -1L

    override fun onCreate() {
        super.onCreate()
        activeServiceRef.set(this)
        securityStore = SecurityStore.create(applicationContext)
        createNotificationChannels()
        syncFromStore(applicationContext)
    }

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_STOP -> {
                stopEngineAndSelf()
                return START_NOT_STICKY
            }
            ACTION_KILL_ALL -> {
                killAndRevoke(applicationContext)
                return START_NOT_STICKY
            }
            else -> {
                startForegroundCompat()
                startEngine()
                return START_STICKY
            }
        }
    }

    override fun onDestroy() {
        stopEngineInternal()
        activeServiceRef.compareAndSet(this, null)
        super.onDestroy()
    }

    private fun startForegroundCompat() {
        val notification = buildForegroundNotification()
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            startForeground(
                NOTIFICATION_ID_FOREGROUND,
                notification,
                ServiceInfo.FOREGROUND_SERVICE_TYPE_DATA_SYNC,
            )
        } else {
            startForeground(NOTIFICATION_ID_FOREGROUND, notification)
        }
    }

    private fun startEngine() {
        if (!engineRunning.compareAndSet(false, true)) {
            refreshForegroundNotification()
            return
        }

        acquireWakeLock()

        val workspaceDir = File(filesDir, "workspace").apply { mkdirs() }
        val auditDir = File(filesDir, "audit").apply { mkdirs() }
        val externalRootDir = Environment.getExternalStorageDirectory()

        toolExecutor = ToolExecutor(
            workspaceDir = workspaceDir,
            externalRootDir = externalRootDir,
            auditDir = auditDir,
            tierProvider = { securityStore.getPermissionTier() },
            approvalCallback = buildApprovalCallback(),
            deviceBridge = buildDeviceBridge(),
        )

        startMcpServerInstance()

        val tunnelToken = securityStore.getCloudflareToken().orEmpty().trim()
        val manager = CloudflaredManager(
            context = applicationContext,
            onStatusChanged = { isConnected, haCount ->
                _snapshot.update {
                    it.copy(
                        tunnelConnected = isConnected,
                        haConnections = haCount,
                    )
                }
                refreshForegroundNotification()
            },
            onLog = { line -> appendLog(line) },
        )
        cloudflaredManager = manager
        manager.start(tunnelToken)

        registerNetworkCallback()
        startHealthWatchdog()

        _snapshot.update {
            it.copy(
                running = true,
                tier = securityStore.getPermissionTier(),
                publicUrl = PUBLIC_MCP_URL,
                localPort = mcpServer?.getBoundPort() ?: LOCAL_PORT,
            )
        }
        appendLog("[Engine] PocketMCP v2.0 引擎已启动 (127.0.0.1:$LOCAL_PORT)")
        refreshForegroundNotification()
    }

    private fun startMcpServerInstance() {
        try {
            mcpServer?.stop()
        } catch (_: Exception) {
        }
        val server = McpHttpServer(
            port = LOCAL_PORT,
            publicUrl = PUBLIC_BASE_URL,
            securityStore = securityStore,
            toolExecutor = toolExecutor,
            sseHeartbeatSec = 25,
            onPairingCode = { pairing: PairingRequest ->
                _snapshot.update { it.copy(activePairing = pairing) }
                appendLog("[OAuth] 收到新配对请求 (${pairing.clientName})，验证码: ${pairing.code}")
                postAlertNotification(
                    title = "PocketMCP OAuth 配对请求",
                    body = "客户端 ${pairing.clientName} 请求授权，验证码: ${pairing.code}",
                )
            },
            onMetrics = { calls, avgMs ->
                _snapshot.update { cur ->
                    cur.copy(
                        totalCalls = calls,
                        avgLatencyMs = avgMs,
                    )
                }
            },
            onLog = { line -> appendLog(line) },
        )
        mcpServer = server
        server.start()
        consecutiveHealthFailures.set(0)
    }

    private fun stopEngineAndSelf() {
        stopEngineInternal()
        stopForeground(STOP_FOREGROUND_REMOVE)
        stopSelf()
    }

    private fun stopEngineInternal() {
        engineRunning.set(false)
        unregisterNetworkCallback()
        stopHealthWatchdog()
        rejectAllPendingApprovals()

        try {
            cloudflaredManager?.stop()
        } catch (_: Exception) {
        }
        cloudflaredManager = null

        try {
            mcpServer?.stop()
        } catch (_: Exception) {
        }
        mcpServer = null

        releaseWakeLock()

        _snapshot.update {
            it.copy(
                running = false,
                tunnelConnected = false,
                haConnections = 0,
                activePairing = null,
                pendingApprovals = emptyList(),
            )
        }
        appendLog("[Engine] PocketMCP 引擎已停止")
    }

    private fun registerNetworkCallback() {
        unregisterNetworkCallback()
        val cm = getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager ?: return
        activeNetworkHandle = cm.activeNetwork?.networkHandle ?: -1L

        val callback = object : ConnectivityManager.NetworkCallback() {
            override fun onAvailable(network: Network) {
                val newHandle = network.networkHandle
                val prevHandle = activeNetworkHandle
                activeNetworkHandle = newHandle
                if (prevHandle != -1L && prevHandle != newHandle && engineRunning.get()) {
                    appendLog("[Net] 检测到网络接口切换，触发 4-HA 隧道快速重连")
                    cloudflaredManager?.triggerFastReconnect()
                }
            }

            override fun onLost(network: Network) {
                if (network.networkHandle == activeNetworkHandle && engineRunning.get()) {
                    appendLog("[Net] 当前网络链路断开，等待新网络恢复")
                }
            }
        }
        val request = NetworkRequest.Builder()
            .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
            .build()
        try {
            cm.registerNetworkCallback(request, callback)
            networkCallback = callback
        } catch (e: Exception) {
            appendLog("[Net] 注册网络切换监听失败: ${e.message ?: "unknown"}")
        }
    }

    private fun unregisterNetworkCallback() {
        val cb = networkCallback ?: return
        networkCallback = null
        val cm = getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager ?: return
        try {
            cm.unregisterNetworkCallback(cb)
        } catch (_: Exception) {
        }
    }

    private fun startHealthWatchdog() {
        stopHealthWatchdog()
        val exec = Executors.newSingleThreadScheduledExecutor { r ->
            Thread(r, "PocketMCP-Watchdog").apply { isDaemon = true }
        }
        watchdogExecutor = exec
        exec.scheduleWithFixedDelay(
            { runHealthCheckOnce() },
            WATCHDOG_INTERVAL_SEC,
            WATCHDOG_INTERVAL_SEC,
            TimeUnit.SECONDS,
        )
    }

    private fun stopHealthWatchdog() {
        watchdogExecutor?.shutdownNow()
        watchdogExecutor = null
    }

    private fun runHealthCheckOnce() {
        if (!engineRunning.get()) return
        val healthy = probeLocalHealth()
        if (healthy) {
            consecutiveHealthFailures.set(0)
            return
        }
        val fails = consecutiveHealthFailures.incrementAndGet()
        if (fails >= 2) {
            appendLog("[Watchdog] 本地 127.0.0.1:$LOCAL_PORT/health 连续 $fails 次探活失败，自动重启 HTTP 服务")
            try {
                startMcpServerInstance()
                appendLog("[Watchdog] 本地 HTTP 服务自愈完成")
            } catch (e: Exception) {
                appendLog("[Watchdog] 自愈重启失败: ${e.message ?: "unknown"}")
            }
        }
    }

    private fun probeLocalHealth(): Boolean {
        val server = mcpServer ?: return false
        if (!server.isRunning()) return false
        var conn: HttpURLConnection? = null
        return try {
            conn = (URL("http://127.0.0.1:$LOCAL_PORT/health").openConnection() as HttpURLConnection).apply {
                connectTimeout = 3_000
                readTimeout = 3_000
                requestMethod = "GET"
            }
            conn.responseCode in 200..299
        } catch (_: Exception) {
            false
        } finally {
            conn?.disconnect()
        }
    }

    private fun buildApprovalCallback(): ApprovalCallback = object : ApprovalCallback {
        override fun requestApproval(toolName: String, summary: String, timeoutSec: Int): Boolean {
            val id = UUID.randomUUID().toString()
            val clampedTimeout = timeoutSec.coerceIn(5, 120)
            val req = PendingApproval(
                id = id,
                toolName = toolName,
                summary = summary,
                createdAtMs = System.currentTimeMillis(),
                timeoutSec = clampedTimeout,
            )
            val entry = ApprovalLatch()
            pendingLatches[id] = entry

            _snapshot.update { cur ->
                cur.copy(pendingApprovals = cur.pendingApprovals + req)
            }
            appendLog("[Approval] 等待确认: $toolName ($summary)")
            postAlertNotification(
                title = "PocketMCP 权限审批",
                body = "工具 $toolName 请求执行: $summary (${clampedTimeout}s 超时自动拒绝)",
            )

            val completed = try {
                entry.latch.await(clampedTimeout.toLong(), TimeUnit.SECONDS)
            } catch (_: InterruptedException) {
                false
            }
            pendingLatches.remove(id)
            _snapshot.update { cur ->
                cur.copy(pendingApprovals = cur.pendingApprovals.filterNot { it.id == id })
            }
            if (!completed) {
                appendLog("[Approval] 审核超时自动拒绝: $toolName")
                return false
            }
            return entry.approved.get()
        }
    }

    private fun buildDeviceBridge(): DeviceBridge = object : DeviceBridge {
        override fun getBatteryPercent(): Int {
            val bm = getSystemService(Context.BATTERY_SERVICE) as? BatteryManager
            val cap = bm?.getIntProperty(BatteryManager.BATTERY_PROPERTY_CAPACITY) ?: -1
            if (cap in 0..100) return cap
            val intent = registerReceiver(null, IntentFilter(Intent.ACTION_BATTERY_CHANGED))
            val level = intent?.getIntExtra(BatteryManager.EXTRA_LEVEL, -1) ?: -1
            val scale = intent?.getIntExtra(BatteryManager.EXTRA_SCALE, -1) ?: -1
            return if (level >= 0 && scale > 0) (level * 100) / scale else -1
        }

        override fun isCharging(): Boolean {
            val bm = getSystemService(Context.BATTERY_SERVICE) as? BatteryManager
            if (bm != null) {
                return bm.isCharging
            }
            val intent = registerReceiver(null, IntentFilter(Intent.ACTION_BATTERY_CHANGED))
            val status = intent?.getIntExtra(BatteryManager.EXTRA_STATUS, -1) ?: -1
            return status == BatteryManager.BATTERY_STATUS_CHARGING ||
                status == BatteryManager.BATTERY_STATUS_FULL
        }

        override fun getDeviceInfo(): Map<String, Any> {
            val snap = _snapshot.value
            return mapOf(
                "manufacturer" to Build.MANUFACTURER,
                "brand" to Build.BRAND,
                "model" to Build.MODEL,
                "device" to Build.DEVICE,
                "android_release" to Build.VERSION.RELEASE,
                "sdk_int" to Build.VERSION.SDK_INT,
                "battery_percent" to getBatteryPercent(),
                "is_charging" to isCharging(),
                "accessibility_enabled" to PocketAccessibilityService.isEnabled(),
                "tunnel_connected" to snap.tunnelConnected,
                "ha_connections" to snap.haConnections,
                "local_port" to snap.localPort,
                "public_url" to snap.publicUrl,
            )
        }

        override fun showNotification(title: String, body: String): Boolean {
            return postAlertNotification(title, body)
        }

        override fun getClipboard(): String {
            val resultRef = AtomicReference("")
            val latch = CountDownLatch(1)
            mainHandler.post {
                try {
                    val cm = getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager
                    val clip = cm?.primaryClip
                    if (clip != null && clip.itemCount > 0) {
                        val text = clip.getItemAt(0)?.coerceToText(applicationContext)?.toString().orEmpty()
                        resultRef.set(text)
                    }
                } catch (_: Exception) {
                } finally {
                    latch.countDown()
                }
            }
            latch.await(2, TimeUnit.SECONDS)
            return resultRef.get()
        }

        override fun setClipboard(text: String): Boolean {
            val ok = AtomicBoolean(false)
            val latch = CountDownLatch(1)
            mainHandler.post {
                try {
                    val cm = getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager
                    if (cm != null) {
                        cm.setPrimaryClip(ClipData.newPlainText("PocketMCP", text))
                        ok.set(true)
                    }
                } catch (_: Exception) {
                } finally {
                    latch.countDown()
                }
            }
            latch.await(2, TimeUnit.SECONDS)
            return ok.get()
        }

        override fun openUrl(url: String): Boolean {
            val trimmed = url.trim()
            if (!trimmed.startsWith("http://", ignoreCase = true) &&
                !trimmed.startsWith("https://", ignoreCase = true)
            ) {
                return false
            }
            return try {
                val intent = Intent(Intent.ACTION_VIEW, Uri.parse(trimmed)).apply {
                    addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                }
                startActivity(intent)
                true
            } catch (_: Exception) {
                false
            }
        }

        override fun vibrate(durationMs: Long): Boolean {
            val dur = durationMs.coerceIn(10L, 5_000L)
            return try {
                val vibrator = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                    val vm = getSystemService(Context.VIBRATOR_MANAGER_SERVICE) as? VibratorManager
                    vm?.defaultVibrator
                } else {
                    @Suppress("DEPRECATION")
                    getSystemService(Context.VIBRATOR_SERVICE) as? Vibrator
                } ?: return false
                if (!vibrator.hasVibrator()) return false
                vibrator.vibrate(VibrationEffect.createOneShot(dur, VibrationEffect.DEFAULT_AMPLITUDE))
                true
            } catch (_: Exception) {
                false
            }
        }

        override fun listInstalledApps(query: String?): List<Map<String, String>> {
            val pm = packageManager
            val mainIntent = Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_LAUNCHER)
            val resolved = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                pm.queryIntentActivities(mainIntent, PackageManager.ResolveInfoFlags.of(0L))
            } else {
                @Suppress("DEPRECATION")
                pm.queryIntentActivities(mainIntent, 0)
            }
            val needle = query?.trim().orEmpty()
            val seen = LinkedHashSet<String>()
            val results = ArrayList<Map<String, String>>()

            for (ri in resolved) {
                val pkg = ri.activityInfo?.packageName ?: continue
                if (!seen.add(pkg)) continue
                val label = ri.loadLabel(pm)?.toString()?.trim().orEmpty().ifEmpty { pkg }
                if (needle.isEmpty() ||
                    label.contains(needle, ignoreCase = true) ||
                    pkg.contains(needle, ignoreCase = true)
                ) {
                    results.add(mapOf("name" to label, "package" to pkg))
                }
            }
            return results.sortedBy { it["name"]?.lowercase(Locale.getDefault()) ?: "" }
        }

        override fun launchApp(target: String): Boolean {
            val needle = target.trim()
            if (needle.isEmpty()) return false
            val pm = packageManager

            val directIntent = pm.getLaunchIntentForPackage(needle)
            if (directIntent != null) {
                return try {
                    directIntent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                    startActivity(directIntent)
                    true
                } catch (_: Exception) {
                    false
                }
            }

            val apps = listInstalledApps(null)
            val matchedPkg = apps.firstOrNull { it["name"].equals(needle, ignoreCase = true) }?.get("package")
                ?: apps.firstOrNull { it["name"]?.contains(needle, ignoreCase = true) == true }?.get("package")
                ?: apps.firstOrNull { it["package"]?.contains(needle, ignoreCase = true) == true }?.get("package")
                ?: return false

            val launchIntent = pm.getLaunchIntentForPackage(matchedPkg) ?: return false
            return try {
                launchIntent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                startActivity(launchIntent)
                true
            } catch (_: Exception) {
                false
            }
        }

        override fun dumpUiTree(maxNodes: Int): String {
            val svc = PocketAccessibilityService.instance
                ?: return "error: 无障碍服务未开启，请在「权限」页开启 PocketMCP 无障碍控制"
            return svc.dumpUiTree(maxNodes)
        }

        override fun runUiAction(action: String, args: Map<String, Any?>): String {
            val svc = PocketAccessibilityService.instance
                ?: return "error: 无障碍服务未开启，请在「权限」页开启 PocketMCP 无障碍控制"
            return svc.executeAction(action, args)
        }

        override fun waitForUiText(text: String, timeoutMs: Long): Map<String, Any> {
            val svc = PocketAccessibilityService.instance
                ?: return mapOf("found" to false, "error" to "accessibility_service_disabled")
            return svc.waitForText(text, timeoutMs)
        }
    }

    private fun createNotificationChannels() {
        val nm = getSystemService(Context.NOTIFICATION_SERVICE) as? NotificationManager ?: return
        val serviceChannel = NotificationChannel(
            CHANNEL_SERVICE,
            "PocketMCP 后台服务",
            NotificationManager.IMPORTANCE_LOW,
        ).apply {
            description = "保持本地 MCP 引擎与 4-HA 公网隧道常驻运行"
            setShowBadge(false)
        }
        val alertChannel = NotificationChannel(
            CHANNEL_ALERTS,
            "PocketMCP 审批与通知",
            NotificationManager.IMPORTANCE_HIGH,
        ).apply {
            description = "工具调用审批、OAuth 配对验证码与系统提醒"
        }
        nm.createNotificationChannel(serviceChannel)
        nm.createNotificationChannel(alertChannel)
    }

    private fun buildForegroundNotification(): Notification {
        val snap = _snapshot.value
        val openIntent = Intent(this, MainActivity::class.java).apply {
            flags = Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP
        }
        val openPending = PendingIntent.getActivity(
            this,
            100,
            openIntent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )

        val killIntent = Intent(this, KillActionReceiver::class.java).apply {
            action = ACTION_KILL_ALL
        }
        val killPending = PendingIntent.getBroadcast(
            this,
            101,
            killIntent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )

        val tunnelText = if (snap.tunnelConnected) {
            "4-HA 隧道在线 (${snap.haConnections}/4)"
        } else {
            "隧道连接中 (${snap.haConnections}/4)"
        }

        return NotificationCompat.Builder(this, CHANNEL_SERVICE)
            .setSmallIcon(android.R.drawable.stat_sys_data_bluetooth)
            .setContentTitle("PocketMCP 运行中")
            .setContentText("$tunnelText | ${snap.tier.title}")
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .setContentIntent(openPending)
            .addAction(0, "熔断停服", killPending)
            .build()
    }

    private fun refreshForegroundNotification() {
        if (!engineRunning.get()) return
        val nm = getSystemService(Context.NOTIFICATION_SERVICE) as? NotificationManager ?: return
        nm.notify(NOTIFICATION_ID_FOREGROUND, buildForegroundNotification())
    }

    private fun postAlertNotification(title: String, body: String): Boolean {
        return try {
            val nm = getSystemService(Context.NOTIFICATION_SERVICE) as? NotificationManager ?: return false
            val openIntent = Intent(this, MainActivity::class.java).apply {
                flags = Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP
            }
            val openPending = PendingIntent.getActivity(
                this,
                200,
                openIntent,
                PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
            )
            val notification = NotificationCompat.Builder(this, CHANNEL_ALERTS)
                .setSmallIcon(android.R.drawable.ic_dialog_info)
                .setContentTitle(title)
                .setContentText(body)
                .setStyle(NotificationCompat.BigTextStyle().bigText(body))
                .setAutoCancel(true)
                .setContentIntent(openPending)
                .build()
            nm.notify(alertNotificationSeq.incrementAndGet(), notification)
            true
        } catch (_: Exception) {
            false
        }
    }

    private fun acquireWakeLock() {
        releaseWakeLock()
        try {
            val pm = getSystemService(Context.POWER_SERVICE) as? PowerManager ?: return
            val wl = pm.newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, "PocketMCP::EngineWakeLock")
            wl.setReferenceCounted(false)
            wl.acquire()
            wakeLock = wl
        } catch (_: Exception) {
        }
    }

    private fun releaseWakeLock() {
        try {
            wakeLock?.let { if (it.isHeld) it.release() }
        } catch (_: Exception) {
        }
        wakeLock = null
    }
}
