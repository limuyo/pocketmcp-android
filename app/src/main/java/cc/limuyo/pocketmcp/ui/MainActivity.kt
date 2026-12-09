package cc.limuyo.pocketmcp.ui

import android.Manifest
import android.content.ClipData
import android.content.ClipboardManager
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.os.Environment
import android.os.PowerManager
import android.provider.Settings
import android.widget.Toast
import androidx.activity.ComponentActivity
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.tween
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Bolt
import androidx.compose.material.icons.rounded.Check
import androidx.compose.material.icons.rounded.ChevronRight
import androidx.compose.material.icons.rounded.Close
import androidx.compose.material.icons.rounded.ContentCopy
import androidx.compose.material.icons.rounded.DeleteForever
import androidx.compose.material.icons.rounded.Hub
import androidx.compose.material.icons.rounded.Key
import androidx.compose.material.icons.rounded.Link
import androidx.compose.material.icons.rounded.Lock
import androidx.compose.material.icons.rounded.PowerSettingsNew
import androidx.compose.material.icons.rounded.Refresh
import androidx.compose.material.icons.rounded.Settings
import androidx.compose.material.icons.rounded.Shield
import androidx.compose.material.icons.rounded.Terminal
import androidx.compose.material.icons.rounded.Tune
import androidx.compose.material.icons.rounded.Visibility
import androidx.compose.material.icons.rounded.VisibilityOff
import androidx.compose.material.icons.rounded.Warning
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.darkColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.alpha
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalLifecycleOwner
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.core.content.ContextCompat
import androidx.core.view.WindowCompat
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import cc.limuyo.pocketmcp.model.PairingRequest
import cc.limuyo.pocketmcp.model.PendingApproval
import cc.limuyo.pocketmcp.model.PermissionTier
import cc.limuyo.pocketmcp.model.ServiceSnapshot
import cc.limuyo.pocketmcp.security.SecurityStore
import cc.limuyo.pocketmcp.service.PocketAccessibilityService
import cc.limuyo.pocketmcp.service.PocketMcpService

// Obsidian / Linear / Nothing Dark Palette
private val BgCanvas = Color(0xFF09090B)
private val SurfaceCard = Color(0xFF111114)
private val SurfaceElevated = Color(0xFF18181C)
private val HairlineBorder = Color(0xFF26262B)
private val TextPrimary = Color(0xFFF4F4F5)
private val TextSecondary = Color(0xFFA1A1AA)
private val TextMuted = Color(0xFF71717A)
private val AccentEmerald = Color(0xFF10B981)
private val AccentAmber = Color(0xFFF59E0B)
private val AccentCrimson = Color(0xFFEF4444)
private val AccentSilver = Color(0xFFE4E4E7)

private val ObsidianColorScheme = darkColorScheme(
    primary = AccentSilver,
    onPrimary = BgCanvas,
    secondary = AccentEmerald,
    onSecondary = BgCanvas,
    background = BgCanvas,
    onBackground = TextPrimary,
    surface = SurfaceCard,
    onSurface = TextPrimary,
    surfaceVariant = SurfaceElevated,
    onSurfaceVariant = TextSecondary,
    outline = HairlineBorder,
    error = AccentCrimson,
    onError = TextPrimary,
)

private enum class NavTab(val label: String, val icon: ImageVector) {
    CONSOLE("总控", Icons.Rounded.Hub),
    ACCESS("权限", Icons.Rounded.Shield),
    CONNECT("接入", Icons.Rounded.Link),
    LOGS("日志", Icons.Rounded.Terminal),
}

private enum class LogFilter(val label: String) {
    ALL("全部"),
    TUNNEL("隧道"),
    TOOLS("工具"),
}

private data class PermissionStatus(
    val notificationsGranted: Boolean,
    val batteryOptimizedIgnored: Boolean,
    val allFilesGranted: Boolean,
    val accessibilityEnabled: Boolean,
)

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        @Suppress("DEPRECATION")
        window.statusBarColor = 0xFF09090B.toInt()
        @Suppress("DEPRECATION")
        window.navigationBarColor = 0xFF09090B.toInt()
        WindowCompat.getInsetsController(window, window.decorView).apply {
            isAppearanceLightStatusBars = false
            isAppearanceLightNavigationBars = false
        }

        PocketMcpService.syncFromStore(applicationContext)

        setContent {
            MaterialTheme(colorScheme = ObsidianColorScheme) {
                PocketMcpApp()
            }
        }
    }
}

@Composable
private fun PocketMcpApp() {
    val context = LocalContext.current
    val lifecycleOwner = LocalLifecycleOwner.current
    val store = remember { SecurityStore.create(context.applicationContext) }
    val snapshot by PocketMcpService.snapshot.collectAsState()

    var currentTab by remember { mutableStateOf(NavTab.CONSOLE) }
    var permRefreshTick by remember { mutableIntStateOf(0) }
    var hasBearerToken by remember { mutableStateOf(store.hasActiveBearerToken()) }
    var freshBearerToken by remember { mutableStateOf<String?>(null) }
    var tokenInput by remember { mutableStateOf(store.getCloudflareToken().orEmpty()) }
    var showKillDialog by remember { mutableStateOf(false) }

    val notificationLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.RequestPermission(),
    ) {
        permRefreshTick++
    }

    DisposableEffect(lifecycleOwner) {
        val observer = LifecycleEventObserver { _, event ->
            if (event == Lifecycle.Event.ON_RESUME) {
                permRefreshTick++
                hasBearerToken = store.hasActiveBearerToken()
                PocketMcpService.syncFromStore(context)
            }
        }
        lifecycleOwner.lifecycle.addObserver(observer)
        onDispose { lifecycleOwner.lifecycle.removeObserver(observer) }
    }

    val permStatus = remember(permRefreshTick) { inspectPermissions(context) }

    Scaffold(
        containerColor = BgCanvas,
        bottomBar = {
            ObsidianBottomBar(
                selected = currentTab,
                pendingCount = snapshot.pendingApprovals.size + if (snapshot.activePairing != null) 1 else 0,
                onSelect = { currentTab = it },
            )
        },
    ) { innerPadding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .background(BgCanvas)
                .padding(innerPadding),
        ) {
            BrandTopBar(snapshot = snapshot)

            Box(modifier = Modifier.weight(1f)) {
                when (currentTab) {
                    NavTab.CONSOLE -> ConsoleTab(
                        snapshot = snapshot,
                        hasBearerToken = hasBearerToken,
                        freshBearerToken = freshBearerToken,
                        onToggleEngine = {
                            if (snapshot.running) {
                                PocketMcpService.stopService(context)
                            } else {
                                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU &&
                                    !permStatus.notificationsGranted
                                ) {
                                    notificationLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
                                }
                                PocketMcpService.startService(context)
                            }
                        },
                        onCopyEndpoint = { copyToClipboard(context, snapshot.publicUrl, "已复制公网 MCP 端点") },
                        onGenerateBearer = {
                            val token = store.initBearerToken()
                            freshBearerToken = token
                            hasBearerToken = true
                            PocketMcpService.appendLog("[Auth] 已生成新 Bearer 令牌（热同步生效）")
                            copyToClipboard(context, token, "已生成并复制 Bearer 令牌")
                        },
                        onCopyFreshBearer = { token ->
                            copyToClipboard(context, token, "已复制 Bearer 令牌")
                        },
                        onDismissFreshBearer = { freshBearerToken = null },
                        onRequestKill = { showKillDialog = true },
                        onReconnectTunnel = {
                            PocketMcpService.triggerTunnelReconnect()
                            Toast.makeText(context, "已触发 4-HA 隧道重连", Toast.LENGTH_SHORT).show()
                        },
                        onCopyPairingCode = { code ->
                            copyToClipboard(context, code, "已复制 OAuth 配对码")
                        },
                        onResolveApproval = { id, ok -> PocketMcpService.resolveApproval(id, ok) },
                    )

                    NavTab.ACCESS -> AccessTab(
                        currentTier = snapshot.tier,
                        tokenInput = tokenInput,
                        onTokenInputChange = { tokenInput = it },
                        onSaveToken = {
                            store.saveCloudflareToken(tokenInput.trim())
                            PocketMcpService.appendLog("[Config] Cloudflare Tunnel Token 已加密保存")
                            Toast.makeText(context, "隧道 Token 已加密保存", Toast.LENGTH_SHORT).show()
                        },
                        onSelectTier = { tier -> PocketMcpService.updateTier(context, tier) },
                        permStatus = permStatus,
                        onOneTapConfigure = {
                            when {
                                !permStatus.notificationsGranted && Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU -> {
                                    notificationLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
                                }
                                !permStatus.batteryOptimizedIgnored -> requestBatteryExemption(context)
                                !permStatus.allFilesGranted -> openAllFilesSettings(context)
                                !permStatus.accessibilityEnabled -> openAccessibilitySettings(context)
                                else -> openColorOsBackgroundSettings(context)
                            }
                        },
                        onRequestNotification = {
                            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                                notificationLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
                            } else {
                                openAppNotificationSettings(context)
                            }
                        },
                        onRequestBattery = { requestBatteryExemption(context) },
                        onRequestColorOs = { openColorOsBackgroundSettings(context) },
                        onRequestAllFiles = { openAllFilesSettings(context) },
                        onRequestAccessibility = { openAccessibilitySettings(context) },
                    )

                    NavTab.CONNECT -> ConnectTab(
                        publicUrl = snapshot.publicUrl,
                        running = snapshot.running,
                        haConnections = snapshot.haConnections,
                        hasToken = tokenInput.isNotBlank(),
                        hasBearer = hasBearerToken,
                        onCopyUrl = { copyToClipboard(context, snapshot.publicUrl, "已复制 Streamable HTTP 端点") },
                        onCopyJson = { json -> copyToClipboard(context, json, "已复制 MCP 客户端 JSON 配置") },
                    )

                    NavTab.LOGS -> LogsTab(
                        logs = snapshot.recentLogs,
                        onCopyLogs = { text -> copyToClipboard(context, text, "已复制终端日志") },
                        onClearLogs = { PocketMcpService.clearLogs() },
                    )
                }
            }
        }
    }

    if (showKillDialog) {
        AlertDialog(
            onDismissRequest = { showKillDialog = false },
            containerColor = SurfaceElevated,
            titleContentColor = TextPrimary,
            textContentColor = TextSecondary,
            icon = {
                Icon(
                    imageVector = Icons.Rounded.Warning,
                    contentDescription = null,
                    tint = AccentCrimson,
                )
            },
            title = {
                Text(
                    text = "确认执行紧急熔断",
                    fontWeight = FontWeight.SemiBold,
                )
            },
            text = {
                Text(
                    text = "此操作将立即停止本地 MCP 服务与 4-HA 隧道，拒绝全部待审核请求，并作废所有已签发的 Bearer 与 OAuth 访问令牌。",
                    lineHeight = 20.sp,
                )
            },
            confirmButton = {
                Button(
                    onClick = {
                        showKillDialog = false
                        freshBearerToken = null
                        hasBearerToken = false
                        PocketMcpService.killAndRevoke(context)
                    },
                    colors = ButtonDefaults.buttonColors(
                        containerColor = AccentCrimson,
                        contentColor = TextPrimary,
                    ),
                    shape = RoundedCornerShape(10.dp),
                ) {
                    Text("立即熔断", fontWeight = FontWeight.SemiBold)
                }
            },
            dismissButton = {
                TextButton(onClick = { showKillDialog = false }) {
                    Text("取消", color = TextSecondary)
                }
            },
        )
    }
}

@Composable
private fun BrandTopBar(snapshot: ServiceSnapshot) {
    val infiniteTransition = rememberInfiniteTransition(label = "pulse")
    val pulseAlpha by infiniteTransition.animateFloat(
        initialValue = 0.35f,
        targetValue = 1.0f,
        animationSpec = infiniteRepeatable(
            animation = tween(durationMillis = 1200),
            repeatMode = RepeatMode.Reverse,
        ),
        label = "dotAlpha",
    )

    val statusColor = when {
        snapshot.running && snapshot.tunnelConnected -> AccentEmerald
        snapshot.running -> AccentAmber
        else -> TextMuted
    }
    val statusText = when {
        snapshot.running && snapshot.tunnelConnected -> "在线"
        snapshot.running -> "隧道连接中"
        else -> "待机"
    }

    Row(
        modifier = Modifier
            .fillMaxWidth()
            .padding(horizontal = 20.dp, vertical = 16.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.SpaceBetween,
    ) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Text(
                text = "POCKETMCP",
                color = TextPrimary,
                fontSize = 16.sp,
                fontWeight = FontWeight.Bold,
                letterSpacing = 2.2.sp,
            )
            Spacer(modifier = Modifier.width(8.dp))
            Box(
                modifier = Modifier
                    .clip(RoundedCornerShape(6.dp))
                    .background(SurfaceElevated)
                    .border(1.dp, HairlineBorder, RoundedCornerShape(6.dp))
                    .padding(horizontal = 6.dp, vertical = 2.dp),
            ) {
                Text(
                    text = "v2.1.0",
                    color = TextSecondary,
                    fontSize = 11.sp,
                    fontFamily = FontFamily.Monospace,
                    fontWeight = FontWeight.Medium,
                )
            }
        }

        Row(
            modifier = Modifier
                .clip(RoundedCornerShape(999.dp))
                .background(SurfaceCard)
                .border(1.dp, HairlineBorder, RoundedCornerShape(999.dp))
                .padding(horizontal = 10.dp, vertical = 5.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Box(
                modifier = Modifier
                    .size(7.dp)
                    .alpha(if (snapshot.running) pulseAlpha else 1f)
                    .clip(CircleShape)
                    .background(statusColor),
            )
            Spacer(modifier = Modifier.width(6.dp))
            Text(
                text = statusText,
                color = if (snapshot.running) TextPrimary else TextSecondary,
                fontSize = 12.sp,
                fontWeight = FontWeight.Medium,
            )
        }
    }
}

@Composable
private fun ObsidianBottomBar(
    selected: NavTab,
    pendingCount: Int,
    onSelect: (NavTab) -> Unit,
) {
    Column(
        modifier = Modifier
            .fillMaxWidth()
            .background(BgCanvas),
    ) {
        Box(
            modifier = Modifier
                .fillMaxWidth()
                .height(1.dp)
                .background(HairlineBorder),
        )
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 12.dp, vertical = 8.dp),
            horizontalArrangement = Arrangement.SpaceEvenly,
            verticalAlignment = Alignment.CenterVertically,
        ) {
            NavTab.entries.forEach { tab ->
                val isSelected = tab == selected
                val tint = if (isSelected) TextPrimary else TextMuted
                Column(
                    modifier = Modifier
                        .weight(1f)
                        .clip(RoundedCornerShape(10.dp))
                        .clickable { onSelect(tab) }
                        .padding(vertical = 6.dp),
                    horizontalAlignment = Alignment.CenterHorizontally,
                ) {
                    Box {
                        Icon(
                            imageVector = tab.icon,
                            contentDescription = tab.label,
                            tint = tint,
                            modifier = Modifier.size(20.dp),
                        )
                        if (tab == NavTab.CONSOLE && pendingCount > 0) {
                            Box(
                                modifier = Modifier
                                    .align(Alignment.TopEnd)
                                    .size(7.dp)
                                    .clip(CircleShape)
                                    .background(AccentAmber),
                            )
                        }
                    }
                    Spacer(modifier = Modifier.height(3.dp))
                    Text(
                        text = tab.label,
                        color = tint,
                        fontSize = 11.sp,
                        fontWeight = if (isSelected) FontWeight.SemiBold else FontWeight.Normal,
                    )
                }
            }
        }
    }
}

@Composable
private fun ConsoleTab(
    snapshot: ServiceSnapshot,
    hasBearerToken: Boolean,
    freshBearerToken: String?,
    onToggleEngine: () -> Unit,
    onCopyEndpoint: () -> Unit,
    onGenerateBearer: () -> Unit,
    onCopyFreshBearer: (String) -> Unit,
    onDismissFreshBearer: () -> Unit,
    onRequestKill: () -> Unit,
    onReconnectTunnel: () -> Unit,
    onCopyPairingCode: (String) -> Unit,
    onResolveApproval: (String, Boolean) -> Unit,
) {
    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(horizontal = 16.dp, vertical = 4.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        // Pinned OAuth Pairing Card
        snapshot.activePairing?.let { pairing ->
            PinnedPairingCard(
                pairing = pairing,
                onCopy = { onCopyPairingCode(pairing.code) },
            )
        }

        // Pinned Pending Tool Approvals
        snapshot.pendingApprovals.forEach { req ->
            PinnedApprovalCard(
                request = req,
                onApprove = { onResolveApproval(req.id, true) },
                onReject = { onResolveApproval(req.id, false) },
            )
        }

        // Core Engine Control Card
        ObsidianCard {
            Button(
                onClick = onToggleEngine,
                modifier = Modifier
                    .fillMaxWidth()
                    .height(52.dp),
                shape = RoundedCornerShape(12.dp),
                colors = if (snapshot.running) {
                    ButtonDefaults.buttonColors(
                        containerColor = SurfaceElevated,
                        contentColor = TextPrimary,
                    )
                } else {
                    ButtonDefaults.buttonColors(
                        containerColor = AccentSilver,
                        contentColor = BgCanvas,
                    )
                },
                border = if (snapshot.running) BorderStroke(1.dp, HairlineBorder) else null,
            ) {
                Icon(
                    imageVector = Icons.Rounded.PowerSettingsNew,
                    contentDescription = null,
                    modifier = Modifier.size(18.dp),
                )
                Spacer(modifier = Modifier.width(8.dp))
                Text(
                    text = if (snapshot.running) "停止引擎" else "启动引擎",
                    fontSize = 15.sp,
                    fontWeight = FontWeight.SemiBold,
                )
            }

            Spacer(modifier = Modifier.height(14.dp))

            // 4-cell Monospace Telemetry Grid
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                TelemetryCell(
                    modifier = Modifier.weight(1f),
                    label = "本地端口",
                    value = snapshot.localPort.toString(),
                    accent = if (snapshot.running) TextPrimary else TextMuted,
                )
                TelemetryCell(
                    modifier = Modifier.weight(1f),
                    label = "HA 隧道",
                    value = "${snapshot.haConnections}/4",
                    accent = when {
                        snapshot.haConnections >= 4 -> AccentEmerald
                        snapshot.haConnections > 0 -> AccentAmber
                        else -> TextMuted
                    },
                    actionIcon = if (snapshot.running) Icons.Rounded.Refresh else null,
                    onAction = onReconnectTunnel,
                )
            }

            Spacer(modifier = Modifier.height(8.dp))

            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                TelemetryCell(
                    modifier = Modifier.weight(1f),
                    label = "累计调用",
                    value = snapshot.totalCalls.toString(),
                    accent = TextPrimary,
                )
                TelemetryCell(
                    modifier = Modifier.weight(1f),
                    label = "平均耗时",
                    value = "${snapshot.avgLatencyMs} ms",
                    accent = TextPrimary,
                )
            }

            Spacer(modifier = Modifier.height(14.dp))

            // Public Endpoint Row
            SectionCaption("公网 MCP 端点")
            Spacer(modifier = Modifier.height(6.dp))
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .clip(RoundedCornerShape(10.dp))
                    .background(BgCanvas)
                    .border(1.dp, HairlineBorder, RoundedCornerShape(10.dp))
                    .clickable { onCopyEndpoint() }
                    .padding(horizontal = 12.dp, vertical = 10.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween,
            ) {
                Text(
                    text = snapshot.publicUrl,
                    color = TextPrimary,
                    fontSize = 12.sp,
                    fontFamily = FontFamily.Monospace,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                    modifier = Modifier.weight(1f),
                )
                Spacer(modifier = Modifier.width(8.dp))
                Icon(
                    imageVector = Icons.Rounded.ContentCopy,
                    contentDescription = "复制端点",
                    tint = TextSecondary,
                    modifier = Modifier.size(16.dp),
                )
            }
        }

        // Bearer Token Management Card
        ObsidianCard {
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween,
            ) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Icon(
                        imageVector = Icons.Rounded.Key,
                        contentDescription = null,
                        tint = TextSecondary,
                        modifier = Modifier.size(17.dp),
                    )
                    Spacer(modifier = Modifier.width(8.dp))
                    Text(
                        text = "Bearer 访问令牌",
                        color = TextPrimary,
                        fontSize = 14.sp,
                        fontWeight = FontWeight.SemiBold,
                    )
                }
                StatusBadge(
                    text = if (hasBearerToken) "已激活" else "未生成",
                    color = if (hasBearerToken) AccentEmerald else TextMuted,
                )
            }

            Spacer(modifier = Modifier.height(8.dp))
            Text(
                text = "一次性明文展示，支持热同步写入安全存储，无需重启本地引擎。",
                color = TextSecondary,
                fontSize = 12.sp,
                lineHeight = 18.sp,
            )

            AnimatedVisibility(visible = freshBearerToken != null) {
                freshBearerToken?.let { token ->
                    Column(modifier = Modifier.padding(top = 10.dp)) {
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .clip(RoundedCornerShape(10.dp))
                                .background(BgCanvas)
                                .border(1.dp, AccentEmerald.copy(alpha = 0.5f), RoundedCornerShape(10.dp))
                                .padding(horizontal = 10.dp, vertical = 8.dp),
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            Text(
                                text = token,
                                color = AccentEmerald,
                                fontSize = 11.sp,
                                fontFamily = FontFamily.Monospace,
                                maxLines = 2,
                                overflow = TextOverflow.Ellipsis,
                                modifier = Modifier.weight(1f),
                            )
                            IconButton(
                                onClick = { onCopyFreshBearer(token) },
                                modifier = Modifier.size(32.dp),
                            ) {
                                Icon(
                                    imageVector = Icons.Rounded.ContentCopy,
                                    contentDescription = "复制令牌",
                                    tint = TextPrimary,
                                    modifier = Modifier.size(16.dp),
                                )
                            }
                            IconButton(
                                onClick = onDismissFreshBearer,
                                modifier = Modifier.size(32.dp),
                            ) {
                                Icon(
                                    imageVector = Icons.Rounded.Close,
                                    contentDescription = "隐藏",
                                    tint = TextMuted,
                                    modifier = Modifier.size(16.dp),
                                )
                            }
                        }
                    }
                }
            }

            Spacer(modifier = Modifier.height(12.dp))
            OutlinedButton(
                onClick = onGenerateBearer,
                modifier = Modifier.fillMaxWidth(),
                shape = RoundedCornerShape(10.dp),
                border = BorderStroke(1.dp, HairlineBorder),
                colors = ButtonDefaults.outlinedButtonColors(contentColor = TextPrimary),
            ) {
                Icon(
                    imageVector = Icons.Rounded.Bolt,
                    contentDescription = null,
                    modifier = Modifier.size(16.dp),
                )
                Spacer(modifier = Modifier.width(6.dp))
                Text(
                    text = if (hasBearerToken) "轮换并复制新令牌" else "生成并复制一次性令牌",
                    fontSize = 13.sp,
                    fontWeight = FontWeight.Medium,
                )
            }
        }

        // Kill Switch Card
        OutlinedButton(
            onClick = onRequestKill,
            modifier = Modifier
                .fillMaxWidth()
                .height(48.dp),
            shape = RoundedCornerShape(12.dp),
            border = BorderStroke(1.dp, AccentCrimson.copy(alpha = 0.55f)),
            colors = ButtonDefaults.outlinedButtonColors(
                containerColor = AccentCrimson.copy(alpha = 0.08f),
                contentColor = AccentCrimson,
            ),
        ) {
            Icon(
                imageVector = Icons.Rounded.DeleteForever,
                contentDescription = null,
                modifier = Modifier.size(18.dp),
            )
            Spacer(modifier = Modifier.width(8.dp))
            Text(
                text = "熔断停服并作废所有令牌",
                fontSize = 13.sp,
                fontWeight = FontWeight.SemiBold,
            )
        }

        Spacer(modifier = Modifier.height(12.dp))
    }
}

@Composable
private fun PinnedPairingCard(
    pairing: PairingRequest,
    onCopy: () -> Unit,
) {
    Surface(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(14.dp),
        color = SurfaceElevated,
        border = BorderStroke(1.dp, AccentAmber.copy(alpha = 0.7f)),
    ) {
        Column(modifier = Modifier.padding(14.dp)) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Icon(
                        imageVector = Icons.Rounded.Lock,
                        contentDescription = null,
                        tint = AccentAmber,
                        modifier = Modifier.size(16.dp),
                    )
                    Spacer(modifier = Modifier.width(6.dp))
                    Text(
                        text = "OAuth 配对验证码",
                        color = AccentAmber,
                        fontSize = 13.sp,
                        fontWeight = FontWeight.SemiBold,
                    )
                }
                Text(
                    text = pairing.clientName,
                    color = TextSecondary,
                    fontSize = 12.sp,
                )
            }
            Spacer(modifier = Modifier.height(10.dp))
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .clip(RoundedCornerShape(10.dp))
                    .background(BgCanvas)
                    .clickable { onCopy() }
                    .padding(horizontal = 14.dp, vertical = 12.dp),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Text(
                    text = pairing.code,
                    color = TextPrimary,
                    fontSize = 22.sp,
                    fontWeight = FontWeight.Bold,
                    fontFamily = FontFamily.Monospace,
                    letterSpacing = 4.sp,
                )
                Icon(
                    imageVector = Icons.Rounded.ContentCopy,
                    contentDescription = "复制配对码",
                    tint = AccentAmber,
                    modifier = Modifier.size(18.dp),
                )
            }
        }
    }
}

@Composable
private fun PinnedApprovalCard(
    request: PendingApproval,
    onApprove: () -> Unit,
    onReject: () -> Unit,
) {
    Surface(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(14.dp),
        color = SurfaceElevated,
        border = BorderStroke(1.dp, AccentAmber.copy(alpha = 0.75f)),
    ) {
        Column(modifier = Modifier.padding(14.dp)) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Icon(
                        imageVector = Icons.Rounded.Warning,
                        contentDescription = null,
                        tint = AccentAmber,
                        modifier = Modifier.size(16.dp),
                    )
                    Spacer(modifier = Modifier.width(6.dp))
                    Text(
                        text = "待审核工具调用",
                        color = AccentAmber,
                        fontSize = 13.sp,
                        fontWeight = FontWeight.SemiBold,
                    )
                }
                Text(
                    text = "${request.timeoutSec}s 超时",
                    color = TextMuted,
                    fontSize = 11.sp,
                    fontFamily = FontFamily.Monospace,
                )
            }
            Spacer(modifier = Modifier.height(8.dp))
            Text(
                text = request.toolName,
                color = TextPrimary,
                fontSize = 14.sp,
                fontFamily = FontFamily.Monospace,
                fontWeight = FontWeight.SemiBold,
            )
            Spacer(modifier = Modifier.height(4.dp))
            Text(
                text = request.summary,
                color = TextSecondary,
                fontSize = 12.sp,
                lineHeight = 18.sp,
            )
            Spacer(modifier = Modifier.height(12.dp))
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                OutlinedButton(
                    onClick = onReject,
                    modifier = Modifier.weight(1f),
                    shape = RoundedCornerShape(10.dp),
                    border = BorderStroke(1.dp, HairlineBorder),
                    colors = ButtonDefaults.outlinedButtonColors(contentColor = TextSecondary),
                ) {
                    Icon(Icons.Rounded.Close, contentDescription = null, modifier = Modifier.size(15.dp))
                    Spacer(modifier = Modifier.width(4.dp))
                    Text("拒绝", fontSize = 13.sp)
                }
                Button(
                    onClick = onApprove,
                    modifier = Modifier.weight(1f),
                    shape = RoundedCornerShape(10.dp),
                    colors = ButtonDefaults.buttonColors(
                        containerColor = AccentEmerald,
                        contentColor = BgCanvas,
                    ),
                ) {
                    Icon(Icons.Rounded.Check, contentDescription = null, modifier = Modifier.size(15.dp))
                    Spacer(modifier = Modifier.width(4.dp))
                    Text("允许", fontSize = 13.sp, fontWeight = FontWeight.SemiBold)
                }
            }
        }
    }
}

@Composable
private fun AccessTab(
    currentTier: PermissionTier,
    tokenInput: String,
    onTokenInputChange: (String) -> Unit,
    onSaveToken: () -> Unit,
    onSelectTier: (PermissionTier) -> Unit,
    permStatus: PermissionStatus,
    onOneTapConfigure: () -> Unit,
    onRequestNotification: () -> Unit,
    onRequestBattery: () -> Unit,
    onRequestColorOs: () -> Unit,
    onRequestAllFiles: () -> Unit,
    onRequestAccessibility: () -> Unit,
) {
    var showTokenPlain by remember { mutableStateOf(false) }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(horizontal = 16.dp, vertical = 4.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        // 3-Tier Permission Selector
        ObsidianCard {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Icon(
                    imageVector = Icons.Rounded.Shield,
                    contentDescription = null,
                    tint = TextSecondary,
                    modifier = Modifier.size(17.dp),
                )
                Spacer(modifier = Modifier.width(8.dp))
                Text(
                    text = "权限档位（实时生效）",
                    color = TextPrimary,
                    fontSize = 14.sp,
                    fontWeight = FontWeight.SemiBold,
                )
            }
            Spacer(modifier = Modifier.height(10.dp))

            val tierOptions = listOf(
                Triple(PermissionTier.APPROVAL_REQUIRED, "01 需要审核", "全部 28 项工具调用均需手机端人工确认"),
                Triple(PermissionTier.FILES_READ_WRITE, "02 文件读写", "自动放行只读、文件读写与设备信息查询；删除与控制需审核"),
                Triple(PermissionTier.FULL_ACCESS, "03 完全访问", "全盘读写删、应用启动、剪贴板与无障碍 UI 控制静默放行，仍拦截高危破坏性系统命令"),
            )

            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                tierOptions.forEach { (tier, label, desc) ->
                    val selected = tier == currentTier
                    val isFull = tier == PermissionTier.FULL_ACCESS
                    val borderColor = when {
                        selected && isFull -> AccentCrimson
                        selected -> AccentSilver
                        isFull -> AccentCrimson.copy(alpha = 0.35f)
                        else -> HairlineBorder
                    }
                    val bgColor = when {
                        selected && isFull -> AccentCrimson.copy(alpha = 0.10f)
                        selected -> SurfaceElevated
                        else -> BgCanvas
                    }
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clip(RoundedCornerShape(10.dp))
                            .background(bgColor)
                            .border(1.dp, borderColor, RoundedCornerShape(10.dp))
                            .clickable { onSelectTier(tier) }
                            .padding(horizontal = 12.dp, vertical = 11.dp),
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Column(modifier = Modifier.weight(1f)) {
                            Row(verticalAlignment = Alignment.CenterVertically) {
                                Text(
                                    text = label,
                                    color = if (isFull && selected) AccentCrimson else TextPrimary,
                                    fontSize = 13.sp,
                                    fontWeight = FontWeight.SemiBold,
                                    fontFamily = FontFamily.Monospace,
                                )
                                if (isFull) {
                                    Spacer(modifier = Modifier.width(6.dp))
                                    Icon(
                                        imageVector = Icons.Rounded.Warning,
                                        contentDescription = null,
                                        tint = AccentCrimson,
                                        modifier = Modifier.size(14.dp),
                                    )
                                }
                            }
                            Spacer(modifier = Modifier.height(3.dp))
                            Text(
                                text = desc,
                                color = TextSecondary,
                                fontSize = 11.sp,
                                lineHeight = 16.sp,
                            )
                        }
                        if (selected) {
                            Icon(
                                imageVector = Icons.Rounded.Check,
                                contentDescription = null,
                                tint = if (isFull) AccentCrimson else AccentEmerald,
                                modifier = Modifier.size(18.dp),
                            )
                        }
                    }
                }
            }
        }

        // Capability Scope Matrix for Current Tier (28 tools)
        ObsidianCard {
            SectionCaption("当前档位能力矩阵（共 28 项工具）")
            Spacer(modifier = Modifier.height(8.dp))
            val (autoText, confirmText) = when (currentTier) {
                PermissionTier.APPROVAL_REQUIRED -> Pair(
                    "无自动放行（严格零信任模式）",
                    "全部 28 项工具：文件系统 14 项、设备与系统 7 项、应用与剪贴板 4 项、无障碍 UI 控制 3 项均需弹窗确认",
                )
                PermissionTier.FILES_READ_WRITE -> Pair(
                    "自动放行 22 项工具：工作区文件读写/批量读取/并发搜索/压缩、设备状态与综合探测、存储查询、通知与震动、剪贴板读写、已安装应用列表、无障碍控件树抓取",
                    "需确认 6 项高影响工具：fs_delete 删除文件、app_launch 启动应用、ui_action 无障碍操作、ui_wait_for 等待控件、phone_open_url 打开链接、system_cmd 系统命令",
                )
                PermissionTier.FULL_ACCESS -> Pair(
                    "静默放行全部 28 项工具：全盘文件读写删与并发搜索、设备探测与通知、剪贴板读写、应用检索与启动、无障碍控件树抓取与点击/长按/输入/滑动",
                    "全部 28 项工具无需弹窗确认，但 system_cmd 仍强制拦截高危破坏性命令模式（DESTRUCTIVE_CMD_PATTERNS）",
                )
            }
            CapabilityRow(title = "自动放行", body = autoText, accent = AccentEmerald)
            Spacer(modifier = Modifier.height(8.dp))
            CapabilityRow(
                title = "人工审批",
                body = confirmText,
                accent = if (currentTier == PermissionTier.FULL_ACCESS) AccentCrimson else AccentAmber,
            )
        }

        // One-tap Setup Wizard Card
        ObsidianCard {
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween,
            ) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Icon(
                        imageVector = Icons.Rounded.Tune,
                        contentDescription = null,
                        tint = TextSecondary,
                        modifier = Modifier.size(17.dp),
                    )
                    Spacer(modifier = Modifier.width(8.dp))
                    Text(
                        text = "隧道与系统权限向导",
                        color = TextPrimary,
                        fontSize = 14.sp,
                        fontWeight = FontWeight.SemiBold,
                    )
                }
                StatusBadge(
                    text = if (tokenInput.isNotBlank()) "Token 已填" else "待配置",
                    color = if (tokenInput.isNotBlank()) AccentEmerald else AccentAmber,
                )
            }

            Spacer(modifier = Modifier.height(10.dp))

            OutlinedTextField(
                value = tokenInput,
                onValueChange = onTokenInputChange,
                modifier = Modifier.fillMaxWidth(),
                label = { Text("Cloudflare Tunnel Token", fontSize = 12.sp) },
                singleLine = true,
                visualTransformation = if (showTokenPlain) {
                    VisualTransformation.None
                } else {
                    PasswordVisualTransformation()
                },
                trailingIcon = {
                    IconButton(onClick = { showTokenPlain = !showTokenPlain }) {
                        Icon(
                            imageVector = if (showTokenPlain) {
                                Icons.Rounded.VisibilityOff
                            } else {
                                Icons.Rounded.Visibility
                            },
                            contentDescription = "切换显示",
                            tint = TextSecondary,
                            modifier = Modifier.size(18.dp),
                        )
                    }
                },
                colors = OutlinedTextFieldDefaults.colors(
                    focusedBorderColor = AccentSilver,
                    unfocusedBorderColor = HairlineBorder,
                    focusedTextColor = TextPrimary,
                    unfocusedTextColor = TextPrimary,
                    focusedLabelColor = TextSecondary,
                    unfocusedLabelColor = TextMuted,
                    cursorColor = AccentSilver,
                ),
                shape = RoundedCornerShape(10.dp),
            )

            Spacer(modifier = Modifier.height(10.dp))

            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                OutlinedButton(
                    onClick = onSaveToken,
                    modifier = Modifier.weight(1f),
                    shape = RoundedCornerShape(10.dp),
                    border = BorderStroke(1.dp, HairlineBorder),
                    colors = ButtonDefaults.outlinedButtonColors(contentColor = TextPrimary),
                ) {
                    Text("保存 Token", fontSize = 12.sp, fontWeight = FontWeight.Medium)
                }
                Button(
                    onClick = onOneTapConfigure,
                    modifier = Modifier.weight(1.3f),
                    shape = RoundedCornerShape(10.dp),
                    colors = ButtonDefaults.buttonColors(
                        containerColor = AccentSilver,
                        contentColor = BgCanvas,
                    ),
                ) {
                    Icon(Icons.Rounded.Settings, contentDescription = null, modifier = Modifier.size(15.dp))
                    Spacer(modifier = Modifier.width(6.dp))
                    Text("一键逐项配置权限", fontSize = 12.sp, fontWeight = FontWeight.SemiBold)
                }
            }

            Spacer(modifier = Modifier.height(14.dp))
            SectionCaption("系统权限状态清单（5 项）")
            Spacer(modifier = Modifier.height(6.dp))

            Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                PermissionItemRow(
                    title = "通知权限",
                    subtitle = "前台常驻通知、审批提醒与 OAuth 验证码",
                    granted = permStatus.notificationsGranted,
                    onClick = onRequestNotification,
                )
                PermissionItemRow(
                    title = "电池优化豁免",
                    subtitle = "防止系统休眠挂起本地 MCP 服务与 4-HA 隧道",
                    granted = permStatus.batteryOptimizedIgnored,
                    onClick = onRequestBattery,
                )
                PermissionItemRow(
                    title = "ColorOS 后台与自启动",
                    subtitle = "允许后台运行并锁定最近任务卡片",
                    granted = null,
                    onClick = onRequestColorOs,
                )
                PermissionItemRow(
                    title = "全盘文件访问",
                    subtitle = "授权读写内部存储文件（MANAGE_EXTERNAL_STORAGE）",
                    granted = permStatus.allFilesGranted,
                    onClick = onRequestAllFiles,
                )
                PermissionItemRow(
                    title = "无障碍服务",
                    subtitle = "第 3 档控件树读取、点击、输入文字与滑动自动化",
                    granted = permStatus.accessibilityEnabled,
                    onClick = onRequestAccessibility,
                )
            }
        }

        Spacer(modifier = Modifier.height(12.dp))
    }
}

@Composable
private fun ConnectTab(
    publicUrl: String,
    running: Boolean,
    haConnections: Int,
    hasToken: Boolean,
    hasBearer: Boolean,
    onCopyUrl: () -> Unit,
    onCopyJson: (String) -> Unit,
) {
    val mcpJsonConfig = remember(publicUrl) {
        """
        {
          "mcpServers": {
            "pocketmcp": {
              "url": "$publicUrl",
              "transport": "streamable-http",
              "headers": {
                "Authorization": "Bearer <YOUR_ACCESS_TOKEN>"
              }
            }
          }
        }
        """.trimIndent()
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(horizontal = 16.dp, vertical = 4.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        // 4-Step Onboarding Guide
        ObsidianCard {
            SectionCaption("Gemini / MCP 客户端接入步骤")
            Spacer(modifier = Modifier.height(10.dp))

            Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                StepRow(
                    step = "01",
                    title = "填入 Cloudflare Tunnel Token",
                    detail = "在「权限」页保存零信任隧道 Token，并完成电池优化豁免。",
                    done = hasToken,
                )
                StepRow(
                    step = "02",
                    title = "启动引擎并确认 4-HA 隧道在线",
                    detail = "在「总控」页点击启动引擎，等待 HA 隧道状态达到 4/4。",
                    done = running && haConnections > 0,
                )
                StepRow(
                    step = "03",
                    title = "准备认证凭据",
                    detail = "生成一次性 Bearer 令牌（推荐），或在客户端发起 OAuth 配对。",
                    done = hasBearer,
                )
                StepRow(
                    step = "04",
                    title = "在客户端填入公网端点",
                    detail = "复制下方 Streamable HTTP 端点或 JSON 配置块导入 Gemini / MCP 客户端。",
                    done = false,
                )
            }
        }

        // Streamable HTTP Endpoint Copy Card
        ObsidianCard {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                SectionCaption("Streamable HTTP 端点")
                StatusBadge(text = "HTTPS / SSE", color = AccentEmerald)
            }
            Spacer(modifier = Modifier.height(8.dp))
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .clip(RoundedCornerShape(10.dp))
                    .background(BgCanvas)
                    .border(1.dp, HairlineBorder, RoundedCornerShape(10.dp))
                    .clickable { onCopyUrl() }
                    .padding(horizontal = 12.dp, vertical = 12.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween,
            ) {
                Text(
                    text = publicUrl,
                    color = TextPrimary,
                    fontSize = 12.sp,
                    fontFamily = FontFamily.Monospace,
                    modifier = Modifier.weight(1f),
                )
                Spacer(modifier = Modifier.width(8.dp))
                Icon(
                    imageVector = Icons.Rounded.ContentCopy,
                    contentDescription = "复制端点",
                    tint = AccentSilver,
                    modifier = Modifier.size(16.dp),
                )
            }
        }

        // JSON Client Config Block
        ObsidianCard {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                SectionCaption("标准 MCP 客户端 JSON 配置")
                TextButton(
                    onClick = { onCopyJson(mcpJsonConfig) },
                    contentPadding = PaddingValues(horizontal = 8.dp, vertical = 2.dp),
                ) {
                    Icon(
                        imageVector = Icons.Rounded.ContentCopy,
                        contentDescription = null,
                        tint = AccentSilver,
                        modifier = Modifier.size(14.dp),
                    )
                    Spacer(modifier = Modifier.width(4.dp))
                    Text("复制 JSON", color = AccentSilver, fontSize = 12.sp)
                }
            }
            Spacer(modifier = Modifier.height(6.dp))
            Box(
                modifier = Modifier
                    .fillMaxWidth()
                    .clip(RoundedCornerShape(10.dp))
                    .background(BgCanvas)
                    .border(1.dp, HairlineBorder, RoundedCornerShape(10.dp))
                    .padding(12.dp),
            ) {
                Text(
                    text = mcpJsonConfig,
                    color = AccentSilver,
                    fontSize = 11.sp,
                    lineHeight = 17.sp,
                    fontFamily = FontFamily.Monospace,
                )
            }
        }

        // Network & ColorOS Tips
        ObsidianCard {
            SectionCaption("网络与后台保活注意事项")
            Spacer(modifier = Modifier.height(8.dp))
            Text(
                text = "1. v2rayNG VPN 模式：请勿将 PocketMCP 加入绕过代理名单，确保 4-HA HTTP/2 隧道能够稳定连接 Cloudflare 边缘节点。",
                color = TextSecondary,
                fontSize = 12.sp,
                lineHeight = 18.sp,
            )
            Spacer(modifier = Modifier.height(6.dp))
            Text(
                text = "2. ColorOS 后台保活：在最近任务界面下拉锁定 PocketMCP，并在应用耗电管理中开启「允许后台活动」与「允许自启动」。",
                color = TextSecondary,
                fontSize = 12.sp,
                lineHeight = 18.sp,
            )
        }

        Spacer(modifier = Modifier.height(12.dp))
    }
}

@Composable
private fun LogsTab(
    logs: List<String>,
    onCopyLogs: (String) -> Unit,
    onClearLogs: () -> Unit,
) {
    var filter by remember { mutableStateOf(LogFilter.ALL) }

    val filteredLogs = remember(logs, filter) {
        when (filter) {
            LogFilter.ALL -> logs
            LogFilter.TUNNEL -> logs.filter {
                it.contains("[Tunnel]", ignoreCase = true) ||
                    it.contains("[Net]", ignoreCase = true) ||
                    it.contains("[Watchdog]", ignoreCase = true)
            }
            LogFilter.TOOLS -> logs.filter {
                it.contains("[Tool", ignoreCase = true) ||
                    it.contains("[Approval]", ignoreCase = true) ||
                    it.contains("[MCP]", ignoreCase = true) ||
                    it.contains("[Auth]", ignoreCase = true) ||
                    it.contains("[OAuth]", ignoreCase = true)
            }
        }
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .padding(horizontal = 16.dp, vertical = 4.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp),
    ) {
        // Filter + Action Toolbar
        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.SpaceBetween,
        ) {
            Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                LogFilter.entries.forEach { item ->
                    val active = item == filter
                    Box(
                        modifier = Modifier
                            .clip(RoundedCornerShape(8.dp))
                            .background(if (active) SurfaceElevated else SurfaceCard)
                            .border(
                                1.dp,
                                if (active) AccentSilver else HairlineBorder,
                                RoundedCornerShape(8.dp),
                            )
                            .clickable { filter = item }
                            .padding(horizontal = 12.dp, vertical = 6.dp),
                    ) {
                        Text(
                            text = item.label,
                            color = if (active) TextPrimary else TextSecondary,
                            fontSize = 12.sp,
                            fontWeight = if (active) FontWeight.SemiBold else FontWeight.Normal,
                        )
                    }
                }
            }

            Row(horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                IconButton(
                    onClick = { onCopyLogs(filteredLogs.joinToString("\n")) },
                    modifier = Modifier.size(34.dp),
                ) {
                    Icon(
                        imageVector = Icons.Rounded.ContentCopy,
                        contentDescription = "复制日志",
                        tint = TextSecondary,
                        modifier = Modifier.size(17.dp),
                    )
                }
                IconButton(
                    onClick = onClearLogs,
                    modifier = Modifier.size(34.dp),
                ) {
                    Icon(
                        imageVector = Icons.Rounded.DeleteForever,
                        contentDescription = "清空日志",
                        tint = TextSecondary,
                        modifier = Modifier.size(18.dp),
                    )
                }
            }
        }

        // Terminal Output Container
        Box(
            modifier = Modifier
                .fillMaxWidth()
                .weight(1f)
                .padding(bottom = 12.dp)
                .clip(RoundedCornerShape(12.dp))
                .background(SurfaceCard)
                .border(1.dp, HairlineBorder, RoundedCornerShape(12.dp))
                .padding(12.dp),
        ) {
            if (filteredLogs.isEmpty()) {
                Text(
                    text = "// 暂无匹配日志输出",
                    color = TextMuted,
                    fontSize = 12.sp,
                    fontFamily = FontFamily.Monospace,
                )
            } else {
                Column(
                    modifier = Modifier
                        .fillMaxSize()
                        .verticalScroll(rememberScrollState()),
                    verticalArrangement = Arrangement.spacedBy(4.dp),
                ) {
                    filteredLogs.asReversed().forEach { line ->
                        val lineColor = when {
                            line.contains("失败") || line.contains("异常") || line.contains("熔断") || line.contains("ERR", true) -> AccentCrimson
                            line.contains("已注册") || line.contains("已启动") || line.contains("自愈完成") -> AccentEmerald
                            line.contains("[Approval]") || line.contains("[OAuth]") -> AccentAmber
                            else -> TextSecondary
                        }
                        Text(
                            text = line,
                            color = lineColor,
                            fontSize = 11.sp,
                            lineHeight = 16.sp,
                            fontFamily = FontFamily.Monospace,
                        )
                    }
                }
            }
        }
    }
}

@Composable
private fun ObsidianCard(content: @Composable () -> Unit) {
    Surface(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(14.dp),
        color = SurfaceCard,
        border = BorderStroke(1.dp, HairlineBorder),
    ) {
        Column(modifier = Modifier.padding(14.dp)) {
            content()
        }
    }
}

@Composable
private fun TelemetryCell(
    modifier: Modifier = Modifier,
    label: String,
    value: String,
    accent: Color,
    actionIcon: ImageVector? = null,
    onAction: (() -> Unit)? = null,
) {
    Column(
        modifier = modifier
            .clip(RoundedCornerShape(10.dp))
            .background(BgCanvas)
            .border(1.dp, HairlineBorder, RoundedCornerShape(10.dp))
            .padding(horizontal = 12.dp, vertical = 10.dp),
    ) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Text(
                text = label,
                color = TextMuted,
                fontSize = 11.sp,
            )
            if (actionIcon != null && onAction != null) {
                Icon(
                    imageVector = actionIcon,
                    contentDescription = "重连",
                    tint = TextSecondary,
                    modifier = Modifier
                        .size(14.dp)
                        .clickable { onAction() },
                )
            }
        }
        Spacer(modifier = Modifier.height(4.dp))
        Text(
            text = value,
            color = accent,
            fontSize = 16.sp,
            fontWeight = FontWeight.SemiBold,
            fontFamily = FontFamily.Monospace,
        )
    }
}

@Composable
private fun SectionCaption(text: String) {
    Text(
        text = text,
        color = TextMuted,
        fontSize = 11.sp,
        fontWeight = FontWeight.SemiBold,
        letterSpacing = 0.6.sp,
    )
}

@Composable
private fun StatusBadge(text: String, color: Color) {
    Box(
        modifier = Modifier
            .clip(RoundedCornerShape(6.dp))
            .background(color.copy(alpha = 0.14f))
            .border(1.dp, color.copy(alpha = 0.35f), RoundedCornerShape(6.dp))
            .padding(horizontal = 7.dp, vertical = 2.dp),
    ) {
        Text(
            text = text,
            color = color,
            fontSize = 11.sp,
            fontWeight = FontWeight.Medium,
        )
    }
}

@Composable
private fun CapabilityRow(title: String, body: String, accent: Color) {
    Column(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(10.dp))
            .background(BgCanvas)
            .border(1.dp, HairlineBorder, RoundedCornerShape(10.dp))
            .padding(10.dp),
    ) {
        Text(
            text = title,
            color = accent,
            fontSize = 12.sp,
            fontWeight = FontWeight.SemiBold,
        )
        Spacer(modifier = Modifier.height(3.dp))
        Text(
            text = body,
            color = TextSecondary,
            fontSize = 11.sp,
            lineHeight = 16.sp,
        )
    }
}

@Composable
private fun PermissionItemRow(
    title: String,
    subtitle: String,
    granted: Boolean?,
    onClick: () -> Unit,
) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(10.dp))
            .background(BgCanvas)
            .border(1.dp, HairlineBorder, RoundedCornerShape(10.dp))
            .clickable { onClick() }
            .padding(horizontal = 12.dp, vertical = 10.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Column(modifier = Modifier.weight(1f)) {
            Text(
                text = title,
                color = TextPrimary,
                fontSize = 13.sp,
                fontWeight = FontWeight.Medium,
            )
            Spacer(modifier = Modifier.height(2.dp))
            Text(
                text = subtitle,
                color = TextMuted,
                fontSize = 11.sp,
                lineHeight = 15.sp,
            )
        }
        Spacer(modifier = Modifier.width(8.dp))
        when (granted) {
            true -> StatusBadge(text = "已开启", color = AccentEmerald)
            false -> StatusBadge(text = "去开启", color = AccentAmber)
            null -> StatusBadge(text = "去设置", color = TextSecondary)
        }
        Spacer(modifier = Modifier.width(4.dp))
        Icon(
            imageVector = Icons.Rounded.ChevronRight,
            contentDescription = null,
            tint = TextMuted,
            modifier = Modifier.size(16.dp),
        )
    }
}

@Composable
private fun StepRow(
    step: String,
    title: String,
    detail: String,
    done: Boolean,
) {
    Row(
        modifier = Modifier.fillMaxWidth(),
        verticalAlignment = Alignment.Top,
    ) {
        Box(
            modifier = Modifier
                .size(26.dp)
                .clip(RoundedCornerShape(7.dp))
                .background(if (done) AccentEmerald.copy(alpha = 0.16f) else SurfaceElevated)
                .border(
                    1.dp,
                    if (done) AccentEmerald.copy(alpha = 0.5f) else HairlineBorder,
                    RoundedCornerShape(7.dp),
                ),
            contentAlignment = Alignment.Center,
        ) {
            if (done) {
                Icon(
                    imageVector = Icons.Rounded.Check,
                    contentDescription = null,
                    tint = AccentEmerald,
                    modifier = Modifier.size(14.dp),
                )
            } else {
                Text(
                    text = step,
                    color = TextSecondary,
                    fontSize = 11.sp,
                    fontFamily = FontFamily.Monospace,
                    fontWeight = FontWeight.SemiBold,
                )
            }
        }
        Spacer(modifier = Modifier.width(10.dp))
        Column(modifier = Modifier.weight(1f)) {
            Text(
                text = title,
                color = TextPrimary,
                fontSize = 13.sp,
                fontWeight = FontWeight.SemiBold,
            )
            Spacer(modifier = Modifier.height(2.dp))
            Text(
                text = detail,
                color = TextSecondary,
                fontSize = 11.sp,
                lineHeight = 16.sp,
            )
        }
    }
}

private fun inspectPermissions(context: Context): PermissionStatus {
    val notifOk = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
        ContextCompat.checkSelfPermission(
            context,
            Manifest.permission.POST_NOTIFICATIONS,
        ) == PackageManager.PERMISSION_GRANTED
    } else {
        true
    }
    val pm = context.getSystemService(Context.POWER_SERVICE) as? PowerManager
    val batteryOk = pm?.isIgnoringBatteryOptimizations(context.packageName) == true
    val filesOk = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
        Environment.isExternalStorageManager()
    } else {
        true
    }
    val accessibilityOk = PocketAccessibilityService.isEnabled()
    return PermissionStatus(
        notificationsGranted = notifOk,
        batteryOptimizedIgnored = batteryOk,
        allFilesGranted = filesOk,
        accessibilityEnabled = accessibilityOk,
    )
}

private fun copyToClipboard(context: Context, text: String, toastMessage: String) {
    val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager
    cm?.setPrimaryClip(ClipData.newPlainText("PocketMCP", text))
    Toast.makeText(context, toastMessage, Toast.LENGTH_SHORT).show()
}

private fun requestBatteryExemption(context: Context) {
    try {
        val intent = Intent(Settings.ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS).apply {
            data = Uri.parse("package:${context.packageName}")
        }
        context.startActivity(intent)
    } catch (_: Exception) {
        openAppDetailsSettings(context)
    }
}

private fun openAllFilesSettings(context: Context) {
    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
        try {
            val intent = Intent(Settings.ACTION_MANAGE_APP_ALL_FILES_ACCESS_PERMISSION).apply {
                data = Uri.parse("package:${context.packageName}")
            }
            context.startActivity(intent)
            return
        } catch (_: Exception) {
        }
    }
    openAppDetailsSettings(context)
}

private fun openAccessibilitySettings(context: Context) {
    try {
        context.startActivity(Intent(Settings.ACTION_ACCESSIBILITY_SETTINGS))
    } catch (_: Exception) {
        openAppDetailsSettings(context)
    }
}

private fun openAppNotificationSettings(context: Context) {
    try {
        val intent = Intent(Settings.ACTION_APP_NOTIFICATION_SETTINGS).apply {
            putExtra(Settings.EXTRA_APP_PACKAGE, context.packageName)
        }
        context.startActivity(intent)
    } catch (_: Exception) {
        openAppDetailsSettings(context)
    }
}

private fun openColorOsBackgroundSettings(context: Context) {
    val candidates = listOf(
        ComponentName("com.coloros.safecenter", "com.coloros.safecenter.startupapp.StartupAppListActivity"),
        ComponentName("com.oplus.battery", "com.oplus.powermanager.fuelgaue.PowerUsageModelActivity"),
        ComponentName("com.coloros.oppoguardelf", "com.coloros.powermanager.fuelgaue.PowerUsageModelActivity"),
    )
    for (cn in candidates) {
        try {
            val intent = Intent().apply { component = cn }
            context.startActivity(intent)
            return
        } catch (_: Exception) {
        }
    }
    openAppDetailsSettings(context)
}

private fun openAppDetailsSettings(context: Context) {
    try {
        val intent = Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS).apply {
            data = Uri.parse("package:${context.packageName}")
        }
        context.startActivity(intent)
    } catch (_: Exception) {
    }
}
