package cc.limuyo.pocketmcp.tools

import cc.limuyo.pocketmcp.model.PermissionTier
import org.json.JSONArray
import org.json.JSONObject
import java.io.BufferedInputStream
import java.io.BufferedOutputStream
import java.io.BufferedReader
import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream
import java.io.InputStreamReader
import java.nio.charset.StandardCharsets
import java.security.MessageDigest
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.concurrent.Callable
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.ExecutorService
import java.net.Inet4Address
import java.net.NetworkInterface
import java.util.concurrent.Executors
import java.util.concurrent.Future
import java.util.concurrent.TimeUnit
import java.util.concurrent.TimeoutException
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.atomic.AtomicReference
import java.util.zip.ZipEntry
import java.util.zip.ZipInputStream
import java.util.zip.ZipOutputStream

interface ApprovalCallback {
    fun requestApproval(toolName: String, summary: String, timeoutSec: Int): Boolean
}

interface DeviceBridge {
    fun getBatteryPercent(): Int
    fun isCharging(): Boolean
    fun getDeviceInfo(): Map<String, Any>
    fun showNotification(title: String, body: String): Boolean
    fun getClipboard(): String
    fun setClipboard(text: String): Boolean
    fun openUrl(url: String): Boolean
    fun vibrate(durationMs: Long): Boolean
    fun listInstalledApps(query: String?): List<Map<String, String>>
    fun launchApp(target: String): Boolean
    fun dumpUiTree(maxNodes: Int): String
    fun runUiAction(action: String, args: Map<String, Any?>): String
    fun waitForUiText(text: String, timeoutMs: Long): Map<String, Any>
}

class ToolExecutor(
    private val workspaceDir: File,
    private val externalRootDir: File,
    private val auditDir: File,
    private val tierProvider: () -> PermissionTier,
    private val approvalCallback: ApprovalCallback,
    private val deviceBridge: DeviceBridge,
) {
    private data class DirCacheEntry(
        val expiresAtMs: Long,
        val items: List<Map<String, Any>>,
    )

    private data class ProbeCacheEntry<T>(
        val expiresAtNs: Long,
        val value: T,
    )

    private val dirCache = ConcurrentHashMap<String, DirCacheEntry>()
    private val deviceInfoCache = AtomicReference<ProbeCacheEntry<Map<String, Any>>?>(null)
    private val appListCache = ConcurrentHashMap<String, ProbeCacheEntry<List<Map<String, String>>>>()
    private val totalCalls = AtomicLong(0L)
    private val totalLatencyMs = AtomicLong(0L)
    private val ioPool: ExecutorService = Executors.newFixedThreadPool(4) { r ->
        Thread(r, "pocketmcp-tool-io").apply { isDaemon = true }
    }

    init {
        if (!workspaceDir.exists()) workspaceDir.mkdirs()
        if (!auditDir.exists()) auditDir.mkdirs()
    }

    fun getStats(): Pair<Long, Long> {
        val calls = totalCalls.get()
        val avg = if (calls <= 0L) 0L else totalLatencyMs.get() / calls
        return calls to avg
    }

    fun listTools(): List<Map<String, Any>> = listOf(
        // --- File tools (14) ---
        toolSchema(
            name = "fs_list",
            description = "List directory entries with 3-second TTL cache",
            properties = mapOf(
                "path" to prop("string", "Relative path in workspace or absolute path in FULL_ACCESS"),
                "include_hidden" to prop("boolean", "Include dot-prefixed entries"),
            ),
            required = emptyList(),
        ),
        toolSchema(
            name = "fs_tree",
            description = "Return an indented directory tree in a single call",
            properties = mapOf(
                "path" to prop("string", "Root directory path"),
                "max_depth" to prop("integer", "Maximum recursion depth (1..8, default 3)"),
                "max_entries" to prop("integer", "Maximum entries to emit (default 200)"),
                "include_hidden" to prop("boolean", "Include dot-prefixed entries"),
            ),
            required = emptyList(),
        ),
        toolSchema(
            name = "fs_read",
            description = "Fast line-based text file reader",
            properties = mapOf(
                "path" to prop("string", "File path to read"),
                "start_line" to prop("integer", "1-based start line (default 1)"),
                "max_lines" to prop("integer", "Maximum lines to read (default 200)"),
                "max_chars" to prop("integer", "Maximum characters to return (default 32768)"),
            ),
            required = listOf("path"),
        ),
        toolSchema(
            name = "fs_batch_read",
            description = "Parallel batch read up to 20 files in a single call",
            properties = mapOf(
                "paths" to mapOf(
                    "type" to "array",
                    "items" to mapOf("type" to "string"),
                    "description" to "List of file paths (max 20)",
                ),
                "max_lines_per_file" to prop("integer", "Maximum lines per file (default 200)"),
                "max_chars_per_file" to prop("integer", "Maximum characters per file (default 16384)"),
            ),
            required = listOf("paths"),
        ),
        toolSchema(
            name = "fs_stat",
            description = "Inspect file or directory metadata and optional SHA-256 digest",
            properties = mapOf(
                "path" to prop("string", "Target path"),
                "sha256" to prop("boolean", "Compute SHA-256 hash for regular files"),
            ),
            required = listOf("path"),
        ),
        toolSchema(
            name = "fs_search",
            description = "4-thread parallel search across filenames and text contents",
            properties = mapOf(
                "query" to prop("string", "Search keyword (case-insensitive)"),
                "path" to prop("string", "Base directory to search"),
                "search_content" to prop("boolean", "Also search inside text files (default true)"),
                "max_results" to prop("integer", "Maximum matches (default 50)"),
            ),
            required = listOf("query"),
        ),
        toolSchema(
            name = "fs_search_batch",
            description = "Concurrent batch search for 1..8 queries in 1 round-trip with 2500ms per-query deadline and shared char budget",
            properties = mapOf(
                "queries" to mapOf(
                    "type" to "array",
                    "description" to "1 to 8 query strings or objects {query, path?, max_results?, case_sensitive?, search_content?}",
                    "items" to mapOf(
                        "type" to "object",
                        "properties" to mapOf(
                            "query" to prop("string", "Search keyword"),
                            "path" to prop("string", "Optional base directory"),
                            "max_results" to prop("integer", "Maximum matches for this query (default 30)"),
                            "case_sensitive" to prop("boolean", "Case-sensitive matching (default false)"),
                            "search_content" to prop("boolean", "Also search inside text files (default true)"),
                        ),
                        "required" to listOf("query"),
                    ),
                ),
                "path" to prop("string", "Optional default base directory for all queries"),
                "max_total_chars" to prop("integer", "Shared character budget across all results (default 60000)"),
            ),
            required = listOf("queries"),
        ),
        toolSchema(
            name = "fs_write",
            description = "Atomically write or append UTF-8 text to a file",
            properties = mapOf(
                "path" to prop("string", "Target file path"),
                "content" to prop("string", "UTF-8 text content"),
                "append" to prop("boolean", "Append instead of atomic overwrite (default false)"),
            ),
            required = listOf("path", "content"),
        ),
        toolSchema(
            name = "fs_patch",
            description = "Exact text replacement in a file with changed-line statistics",
            properties = mapOf(
                "path" to prop("string", "Target file path"),
                "old_text" to prop("string", "Exact substring to replace"),
                "new_text" to prop("string", "Replacement text"),
                "replace_all" to prop("boolean", "Replace all occurrences (default false)"),
            ),
            required = listOf("path", "old_text", "new_text"),
        ),
        toolSchema(
            name = "fs_mkdir",
            description = "Create a directory and any missing parent directories",
            properties = mapOf(
                "path" to prop("string", "Directory path to create"),
            ),
            required = listOf("path"),
        ),
        toolSchema(
            name = "fs_move",
            description = "Move or rename a file or directory",
            properties = mapOf(
                "source" to prop("string", "Source path"),
                "destination" to prop("string", "Destination path"),
                "overwrite" to prop("boolean", "Overwrite destination if it exists (default false)"),
            ),
            required = listOf("source", "destination"),
        ),
        toolSchema(
            name = "fs_copy",
            description = "Zero-copy FileChannel.transferTo file copy or recursive directory copy",
            properties = mapOf(
                "source" to prop("string", "Source path"),
                "destination" to prop("string", "Destination path"),
                "overwrite" to prop("boolean", "Overwrite destination if it exists (default false)"),
            ),
            required = listOf("source", "destination"),
        ),
        toolSchema(
            name = "fs_zip",
            description = "Compress or extract standard ZIP archives with ZipSlip protection",
            properties = mapOf(
                "action" to prop("string", "compress or extract"),
                "source" to prop("string", "Source file/dir (compress) or ZIP file (extract)"),
                "destination" to prop("string", "Output ZIP path (compress) or output directory (extract)"),
            ),
            required = listOf("action", "source", "destination"),
        ),
        toolSchema(
            name = "fs_delete",
            description = "Delete a file or directory",
            properties = mapOf(
                "path" to prop("string", "Target path to delete"),
                "recursive" to prop("boolean", "Allow recursive directory deletion (default false)"),
            ),
            required = listOf("path"),
        ),
        // --- Device tools (8) ---
        toolSchema(
            name = "phone_status",
            description = "Query battery, charging state, permission tier, device info (60s TTL cache), and metrics",
            properties = mapOf(
                "force_refresh" to prop("boolean", "Bypass 60s probe cache for device info (default false)"),
            ),
            required = emptyList(),
        ),
        toolSchema(
            name = "phone_device_spec",
            description = "1-shot concurrent device orientation probe (device, battery, storage, network, clipboard) with 2500ms per-section timeout",
            properties = mapOf(
                "include" to mapOf(
                    "type" to "array",
                    "items" to mapOf("type" to "string"),
                    "description" to "Optional sections to include (default: device, battery, storage, network, clipboard)",
                ),
                "force_refresh" to prop("boolean", "Bypass 60s probe cache for static device info (default false)"),
            ),
            required = emptyList(),
        ),
        toolSchema(
            name = "phone_storage",
            description = "Query workspace and external storage capacity and free space",
            properties = emptyMap(),
            required = emptyList(),
        ),
        toolSchema(
            name = "phone_notify",
            description = "Post a local Android notification",
            properties = mapOf(
                "title" to prop("string", "Notification title"),
                "body" to prop("string", "Notification body"),
            ),
            required = listOf("title", "body"),
        ),
        toolSchema(
            name = "phone_clipboard_get",
            description = "Read current plain-text clipboard content",
            properties = emptyMap(),
            required = emptyList(),
        ),
        toolSchema(
            name = "phone_clipboard_set",
            description = "Write plain text to device clipboard",
            properties = mapOf(
                "text" to prop("string", "Clipboard text"),
            ),
            required = listOf("text"),
        ),
        toolSchema(
            name = "phone_open_url",
            description = "Open an http or https URL on the device",
            properties = mapOf(
                "url" to prop("string", "HTTP/HTTPS URL to open"),
            ),
            required = listOf("url"),
        ),
        toolSchema(
            name = "phone_vibrate",
            description = "Trigger device haptic vibration",
            properties = mapOf(
                "duration_ms" to prop("integer", "Vibration duration in ms (10..5000, default 120)"),
            ),
            required = emptyList(),
        ),
        // --- App & Accessibility tools (5) ---
        toolSchema(
            name = "app_list",
            description = "List installed launchable apps with optional keyword filter and 60s TTL probe cache",
            properties = mapOf(
                "query" to prop("string", "Optional filter by app name or package name"),
                "force_refresh" to prop("boolean", "Bypass 60s PackageManager probe cache (default false)"),
            ),
            required = emptyList(),
        ),
        toolSchema(
            name = "app_launch",
            description = "Launch an installed app by target (app name or package name)",
            properties = mapOf(
                "target" to prop("string", "App name or package name (e.g. 'Settings' or 'com.android.settings')"),
                "package_name" to prop("string", "Optional legacy alias for target"),
            ),
            required = listOf("target"),
        ),
        toolSchema(
            name = "ui_tree",
            description = "Dump current accessibility UI hierarchy tree",
            properties = mapOf(
                "max_nodes" to prop("integer", "Maximum UI nodes to return (default 150)"),
            ),
            required = emptyList(),
        ),
        toolSchema(
            name = "ui_action",
            description = "Perform an accessibility UI action (click, long_click, input, swipe, back, home, recents)",
            properties = mapOf(
                "action" to prop("string", "Action type"),
                "text" to prop("string", "Target text or input text"),
                "x" to prop("integer", "Optional X coordinate"),
                "y" to prop("integer", "Optional Y coordinate"),
                "x2" to prop("integer", "Optional swipe end X"),
                "y2" to prop("integer", "Optional swipe end Y"),
            ),
            required = listOf("action"),
        ),
        toolSchema(
            name = "ui_wait_for",
            description = "Wait until specific text appears on screen via accessibility",
            properties = mapOf(
                "text" to prop("string", "Text to wait for"),
                "timeout_ms" to prop("integer", "Timeout in milliseconds (default 5000)"),
            ),
            required = listOf("text"),
        ),
        // --- System tool (1) ---
        toolSchema(
            name = "system_cmd",
            description = "Execute a shell command with timeout and destructive-command guard",
            properties = mapOf(
                "command" to prop("string", "Shell command to execute"),
                "timeout_sec" to prop("integer", "Timeout in seconds (1..60, default 15)"),
                "cwd" to prop("string", "Optional working directory"),
            ),
            required = listOf("command"),
        ),
    )

    fun execute(toolName: String, arguments: JSONObject, actor: String): JSONObject {
        val startNs = System.nanoTime()
        val tier = tierProvider()
        var ok = false
        var errorMsg: String? = null

        val response = try {
            if (!KNOWN_TOOLS.contains(toolName)) {
                errorMsg = "Unknown tool: $toolName"
                mcpError("Unknown tool: $toolName")
            } else {
                val needsApproval = requiresApproval(toolName, tier)
                if (needsApproval) {
                    val summary = buildApprovalSummary(toolName, arguments)
                    val approved = approvalCallback.requestApproval(toolName, summary, DEFAULT_APPROVAL_TIMEOUT_SEC)
                    if (!approved) {
                        errorMsg = "User denied or timed out approval for $toolName"
                        mcpError("Approval denied or timed out for $toolName")
                    } else {
                        ok = true
                        dispatchTool(toolName, arguments, tier)
                    }
                } else {
                    ok = true
                    dispatchTool(toolName, arguments, tier)
                }
            }
        } catch (e: Exception) {
            ok = false
            errorMsg = e.message ?: e.javaClass.simpleName
            mcpError("Tool $toolName failed: ${errorMsg}")
        } finally {
            val elapsedMs = ((System.nanoTime() - startNs) / 1_000_000L).coerceAtLeast(0L)
            totalCalls.incrementAndGet()
            totalLatencyMs.addAndGet(elapsedMs)
            appendAuditLog(
                actor = actor,
                tier = tier,
                toolName = toolName,
                arguments = arguments,
                ok = ok,
                latencyMs = elapsedMs,
                error = errorMsg,
            )
        }
        return response
    }

    private fun requiresApproval(toolName: String, tier: PermissionTier): Boolean = when (tier) {
        PermissionTier.APPROVAL_REQUIRED -> true
        PermissionTier.FILES_READ_WRITE -> HIGH_IMPACT_TOOLS.contains(toolName)
        PermissionTier.FULL_ACCESS -> false
    }

    private fun dispatchTool(toolName: String, args: JSONObject, tier: PermissionTier): JSONObject {
        val data: Any = when (toolName) {
            "fs_list" -> execFsList(args, tier)
            "fs_tree" -> execFsTree(args, tier)
            "fs_read" -> execFsRead(args, tier)
            "fs_batch_read" -> execFsBatchRead(args, tier)
            "fs_stat" -> execFsStat(args, tier)
            "fs_search" -> execFsSearch(args, tier)
            "fs_search_batch" -> execFsSearchBatch(args, tier)
            "fs_write" -> execFsWrite(args, tier)
            "fs_patch" -> execFsPatch(args, tier)
            "fs_mkdir" -> execFsMkdir(args, tier)
            "fs_move" -> execFsMove(args, tier)
            "fs_copy" -> execFsCopy(args, tier)
            "fs_zip" -> execFsZip(args, tier)
            "fs_delete" -> execFsDelete(args, tier)
            "phone_status" -> execPhoneStatus(args, tier)
            "phone_device_spec" -> execPhoneDeviceSpec(args, tier)
            "phone_storage" -> execPhoneStorage()
            "phone_notify" -> execPhoneNotify(args)
            "phone_clipboard_get" -> mapOf("text" to deviceBridge.getClipboard())
            "phone_clipboard_set" -> {
                val text = argString(args, "text", "")
                mapOf("ok" to deviceBridge.setClipboard(text), "length" to text.length)
            }
            "phone_open_url" -> execPhoneOpenUrl(args)
            "phone_vibrate" -> {
                val ms = argLong(args, "duration_ms", 120L).coerceIn(10L, 5000L)
                mapOf("ok" to deviceBridge.vibrate(ms), "durationMs" to ms)
            }
            "app_list" -> {
                val q = argString(args, "query", "").takeIf { it.isNotEmpty() }
                val forceRefresh = argBoolean(args, "force_refresh", false)
                val (apps, cached) = getCachedAppList(q, forceRefresh)
                mapOf("count" to apps.size, "cached" to cached, "apps" to apps)
            }
            "app_launch" -> {
                val target = argString(args, "target", argString(args, "package_name", ""))
                require(target.isNotEmpty()) { "target is required" }
                mapOf("ok" to deviceBridge.launchApp(target), "target" to target)
            }
            "ui_tree" -> {
                val maxNodes = argInt(args, "max_nodes", 150).coerceIn(10, 1000)
                mapOf("tree" to deviceBridge.dumpUiTree(maxNodes), "maxNodes" to maxNodes)
            }
            "ui_action" -> {
                val action = argString(args, "action", "")
                require(action.isNotEmpty()) { "action is required" }
                val map = LinkedHashMap<String, Any?>()
                val keys = args.keys()
                while (keys.hasNext()) {
                    val k = keys.next()
                    map[k] = args.opt(k)
                }
                mapOf("result" to deviceBridge.runUiAction(action, map))
            }
            "ui_wait_for" -> {
                val text = argString(args, "text", "")
                require(text.isNotEmpty()) { "text is required" }
                val timeoutMs = argLong(args, "timeout_ms", 5000L).coerceIn(500L, 30_000L)
                deviceBridge.waitForUiText(text, timeoutMs)
            }
            "system_cmd" -> execSystemCmd(args, tier)
            else -> throw IllegalArgumentException("Unsupported tool: $toolName")
        }
        return mcpSuccess(toJsonValue(data))
    }

    // ==================== File Engine (14 tools) ====================

    private fun execFsList(args: JSONObject, tier: PermissionTier): Map<String, Any> {
        val rawPath = argString(args, "path", "")
        val includeHidden = argBoolean(args, "include_hidden", false)
        val dir = resolvePath(rawPath, tier)
        require(dir.exists() && dir.isDirectory) { "Directory not found: ${dir.path}" }

        val cacheKey = "${dir.canonicalPath}|$includeHidden"
        val now = System.currentTimeMillis()
        val cached = dirCache[cacheKey]
        if (cached != null && now <= cached.expiresAtMs) {
            return mapOf(
                "path" to dir.canonicalPath,
                "cached" to true,
                "count" to cached.items.size,
                "entries" to cached.items,
            )
        }

        val children = dir.listFiles()?.asSequence()
            ?.filter { includeHidden || !it.name.startsWith(".") }
            ?.sortedWith(compareBy<File>({ !it.isDirectory }, { it.name.lowercase(Locale.ROOT) }))
            ?.take(500)
            ?.map { f ->
                mapOf<String, Any>(
                    "name" to f.name,
                    "type" to if (f.isDirectory) "dir" else "file",
                    "sizeBytes" to if (f.isFile) f.length() else 0L,
                    "lastModifiedMs" to f.lastModified(),
                )
            }
            ?.toList()
            ?: emptyList()

        dirCache[cacheKey] = DirCacheEntry(now + DIR_CACHE_TTL_MS, children)
        return mapOf(
            "path" to dir.canonicalPath,
            "cached" to false,
            "count" to children.size,
            "entries" to children,
        )
    }

    private fun execFsTree(args: JSONObject, tier: PermissionTier): Map<String, Any> {
        val rawPath = argString(args, "path", "")
        val maxDepth = argInt(args, "max_depth", 3).coerceIn(1, 8)
        val maxEntries = argInt(args, "max_entries", 200).coerceIn(1, 1000)
        val includeHidden = argBoolean(args, "include_hidden", false)
        val root = resolvePath(rawPath, tier)
        require(root.exists() && root.isDirectory) { "Directory not found: ${root.path}" }

        val lines = mutableListOf<String>()
        lines.add(root.name.ifEmpty { root.path } + "/")
        var count = 0
        var truncated = false

        fun walk(dir: File, depth: Int, indent: String) {
            if (depth > maxDepth || truncated) return
            val children = dir.listFiles()
                ?.filter { includeHidden || !it.name.startsWith(".") }
                ?.sortedWith(compareBy<File>({ !it.isDirectory }, { it.name.lowercase(Locale.ROOT) }))
                ?: return
            for (child in children) {
                if (count >= maxEntries) {
                    truncated = true
                    return
                }
                count++
                if (child.isDirectory) {
                    lines.add("$indent${child.name}/")
                    walk(child, depth + 1, "$indent  ")
                } else {
                    lines.add("$indent${child.name} (${child.length()} B)")
                }
            }
        }
        walk(root, 1, "  ")

        return mapOf(
            "path" to root.canonicalPath,
            "entriesCount" to count,
            "truncated" to truncated,
            "tree" to lines.joinToString("\n"),
        )
    }

    private fun execFsRead(args: JSONObject, tier: PermissionTier): Map<String, Any> {
        val rawPath = argString(args, "path", "")
        require(rawPath.isNotEmpty()) { "path is required" }
        val startLine = argInt(args, "start_line", 1).coerceAtLeast(1)
        val maxLines = argInt(args, "max_lines", 200).coerceIn(1, 2000)
        val maxChars = argInt(args, "max_chars", 32_768).coerceIn(256, 262_144)
        val file = resolvePath(rawPath, tier)
        return readFileLines(file, startLine, maxLines, maxChars)
    }

    private fun execFsBatchRead(args: JSONObject, tier: PermissionTier): Map<String, Any> {
        val paths = argStringList(args, "paths")
        require(paths.isNotEmpty()) { "paths list is required" }
        require(paths.size <= MAX_BATCH_READ_FILES) {
            "fs_batch_read supports at most $MAX_BATCH_READ_FILES files per call"
        }
        val maxLines = argInt(args, "max_lines_per_file", 200).coerceIn(1, 1000)
        val maxChars = argInt(args, "max_chars_per_file", 16_384).coerceIn(256, 131_072)

        val tasks = paths.map { p ->
            Callable<Map<String, Any>> {
                try {
                    val file = resolvePath(p, tier)
                    readFileLines(file, 1, maxLines, maxChars) + ("requestedPath" to p) + ("ok" to true)
                } catch (e: Exception) {
                    mapOf(
                        "requestedPath" to p,
                        "ok" to false,
                        "error" to (e.message ?: "Read failed"),
                    )
                }
            }
        }
        val futures = ioPool.invokeAll(tasks, IO_BATCH_TIMEOUT_MS, TimeUnit.MILLISECONDS)
        val results = paths.zip(futures).map { (p, f) ->
            if (f.isCancelled) {
                mapOf(
                    "requestedPath" to p,
                    "ok" to false,
                    "error" to "Read timed out",
                )
            } else {
                try {
                    f.get()
                } catch (e: Exception) {
                    val cause = e.cause ?: e
                    mapOf(
                        "requestedPath" to p,
                        "ok" to false,
                        "error" to (cause.message ?: "Read failed"),
                    )
                }
            }
        }
        return mapOf("count" to results.size, "files" to results)
    }

    private fun readFileLines(
        file: File,
        startLine: Int,
        maxLines: Int,
        maxChars: Int,
    ): Map<String, Any> {
        require(file.exists() && file.isFile) { "File not found: ${file.path}" }
        val sb = StringBuilder()
        var currentLine = 0
        var emittedLines = 0
        var truncated = false

        BufferedReader(InputStreamReader(FileInputStream(file), StandardCharsets.UTF_8), 16_384).use { br ->
            while (true) {
                val line = br.readLine() ?: break
                currentLine++
                if (currentLine < startLine) continue
                if (emittedLines >= maxLines) {
                    truncated = true
                    break
                }
                val addition = if (emittedLines == 0) line else "\n$line"
                if (sb.length + addition.length > maxChars) {
                    val remain = (maxChars - sb.length).coerceAtLeast(0)
                    if (remain > 0) sb.append(addition.substring(0, remain))
                    truncated = true
                    break
                }
                sb.append(addition)
                emittedLines++
            }
        }

        return mapOf(
            "path" to file.canonicalPath,
            "startLine" to startLine,
            "linesRead" to emittedLines,
            "sizeBytes" to file.length(),
            "truncated" to truncated,
            "content" to sb.toString(),
        )
    }

    private fun execFsStat(args: JSONObject, tier: PermissionTier): Map<String, Any> {
        val rawPath = argString(args, "path", "")
        require(rawPath.isNotEmpty()) { "path is required" }
        val wantHash = argBoolean(args, "sha256", false)
        val file = resolvePath(rawPath, tier)
        if (!file.exists()) {
            return mapOf("path" to file.path, "exists" to false)
        }
        val out = LinkedHashMap<String, Any>()
        out["path"] = file.canonicalPath
        out["exists"] = true
        out["isDirectory"] = file.isDirectory
        out["isFile"] = file.isFile
        out["sizeBytes"] = if (file.isFile) file.length() else 0L
        out["lastModifiedMs"] = file.lastModified()
        out["readable"] = file.canRead()
        out["writable"] = file.canWrite()
        if (wantHash && file.isFile) {
            out["sha256"] = computeFileSha256(file)
        }
        return out
    }

    private fun execFsSearch(args: JSONObject, tier: PermissionTier): Map<String, Any> {
        val query = argString(args, "query", "")
        require(query.isNotEmpty()) { "query is required" }
        val rawPath = argString(args, "path", "")
        val searchContent = argBoolean(args, "search_content", true)
        val maxResults = argInt(args, "max_results", 50).coerceIn(1, 200)
        val root = resolvePath(rawPath, tier)
        require(root.exists() && root.isDirectory) { "Directory not found: ${root.path}" }

        val needle = query.lowercase(Locale.ROOT)
        val candidates = mutableListOf<File>()
        val stack = ArrayDeque<File>()
        stack.add(root)
        while (stack.isNotEmpty() && candidates.size < MAX_SEARCH_SCAN_FILES) {
            val dir = stack.removeLast()
            val files = dir.listFiles() ?: continue
            for (f in files) {
                if (f.isDirectory) {
                    if (!SKIP_SEARCH_DIRS.contains(f.name) && !f.name.startsWith(".")) {
                        stack.add(f)
                    }
                } else {
                    candidates.add(f)
                }
            }
        }

        val matches = java.util.Collections.synchronizedList(mutableListOf<Map<String, Any>>())
        val partitions = candidates.chunked(((candidates.size + 3) / 4).coerceAtLeast(1))
        val tasks = partitions.map { chunk ->
            Callable {
                for (file in chunk) {
                    if (matches.size >= maxResults) break
                    if (file.name.lowercase(Locale.ROOT).contains(needle)) {
                        synchronized(matches) {
                            if (matches.size < maxResults) {
                                matches.add(
                                    mapOf(
                                        "path" to file.canonicalPath,
                                        "matchType" to "filename",
                                        "line" to 0,
                                        "snippet" to file.name,
                                    ),
                                )
                            }
                        }
                        if (matches.size >= maxResults) break
                    }
                    if (searchContent && isSearchableTextFile(file)) {
                        try {
                            BufferedReader(
                                InputStreamReader(FileInputStream(file), StandardCharsets.UTF_8),
                                8192,
                            ).use { br ->
                                var lineNo = 0
                                while (matches.size < maxResults) {
                                    val line = br.readLine() ?: break
                                    lineNo++
                                    if (line.lowercase(Locale.ROOT).contains(needle)) {
                                        synchronized(matches) {
                                            if (matches.size < maxResults) {
                                                matches.add(
                                                    mapOf(
                                                        "path" to file.canonicalPath,
                                                        "matchType" to "content",
                                                        "line" to lineNo,
                                                        "snippet" to line.trim().take(200),
                                                    ),
                                                )
                                            }
                                        }
                                        break
                                    }
                                }
                            }
                        } catch (_: Exception) {
                            // Ignore unreadable files
                        }
                    }
                }
            }
        }
        val futures = ioPool.invokeAll(tasks, IO_BATCH_TIMEOUT_MS, TimeUnit.MILLISECONDS)
        futures.forEach { f ->
            if (!f.isCancelled) {
                try {
                    f.get()
                } catch (_: Exception) {
                    // Ignore individual worker failures
                }
            }
        }

        return mapOf(
            "query" to query,
            "scannedFiles" to candidates.size,
            "count" to matches.size,
            "matches" to matches.toList(),
        )
    }

    private data class BatchSearchSpec(
        val query: String,
        val path: String,
        val maxResults: Int,
        val caseSensitive: Boolean,
        val searchContent: Boolean,
    )

    private fun execFsSearchBatch(args: JSONObject, tier: PermissionTier): Map<String, Any> {
        val rawArr = args.optJSONArray("queries")
            ?: throw IllegalArgumentException("queries array is required")
        require(rawArr.length() in 1..MAX_BATCH_SEARCH_QUERIES) {
            "queries must contain between 1 and $MAX_BATCH_SEARCH_QUERIES items"
        }
        val defaultPath = argString(args, "path", "")
        if (defaultPath.isNotEmpty()) {
            resolvePath(defaultPath, tier)
        }
        val rawBudget = if (args.has("max_total_chars")) {
            argInt(args, "max_total_chars", DEFAULT_BATCH_SEARCH_MAX_CHARS)
        } else {
            argInt(args, "max_chars", DEFAULT_BATCH_SEARCH_MAX_CHARS)
        }
        val maxTotalChars = rawBudget.coerceIn(256, 262_144)

        val specs = ArrayList<BatchSearchSpec>(rawArr.length())
        for (i in 0 until rawArr.length()) {
            when (val item = rawArr.opt(i)) {
                is JSONObject -> {
                    val q = argString(item, "query", "").trim()
                    require(q.isNotEmpty()) { "queries[$i].query is required" }
                    val itemPath = argString(item, "path", defaultPath)
                    resolvePath(itemPath, tier)
                    specs.add(
                        BatchSearchSpec(
                            query = q,
                            path = itemPath,
                            maxResults = argInt(item, "max_results", 30).coerceIn(1, 200),
                            caseSensitive = argBoolean(item, "case_sensitive", false),
                            searchContent = argBoolean(item, "search_content", true),
                        ),
                    )
                }
                is String -> {
                    val q = item.trim()
                    require(q.isNotEmpty()) { "queries[$i] must not be blank" }
                    resolvePath(defaultPath, tier)
                    specs.add(
                        BatchSearchSpec(
                            query = q,
                            path = defaultPath,
                            maxResults = 30,
                            caseSensitive = false,
                            searchContent = true,
                        ),
                    )
                }
                else -> throw IllegalArgumentException("queries[$i] must be a string or object")
            }
        }

        val submitNs = System.nanoTime()
        val futures: List<Pair<BatchSearchSpec, Future<Map<String, Any>>>> = specs.map { spec ->
            val deadlineNs = submitNs + BATCH_QUERY_TIMEOUT_MS * 1_000_000L
            val future = ioPool.submit(
                Callable {
                    runSingleBatchSearch(spec, tier, deadlineNs)
                },
            )
            spec to future
        }

        val rawResults = ArrayList<Map<String, Any>>(specs.size)
        for ((spec, future) in futures) {
            val remainingMs = ((submitNs + BATCH_QUERY_TIMEOUT_MS * 1_000_000L - System.nanoTime()) / 1_000_000L)
                .coerceAtLeast(1L)
            val res = try {
                future.get(remainingMs, TimeUnit.MILLISECONDS)
            } catch (_: TimeoutException) {
                future.cancel(true)
                mapOf(
                    "query" to spec.query,
                    "path" to spec.path,
                    "ok" to false,
                    "timeout" to true,
                    "count" to 0,
                    "matches" to emptyList<Map<String, Any>>(),
                )
            } catch (e: Exception) {
                val cause = e.cause ?: e
                mapOf(
                    "query" to spec.query,
                    "path" to spec.path,
                    "ok" to false,
                    "error" to (cause.message ?: cause.javaClass.simpleName),
                    "count" to 0,
                    "matches" to emptyList<Map<String, Any>>(),
                )
            }
            rawResults.add(res)
        }

        var usedChars = 0
        var budgetTruncated = false
        val finalResults = ArrayList<Map<String, Any>>(rawResults.size)
        for (res in rawResults) {
            @Suppress("UNCHECKED_CAST")
            val matches = res["matches"] as? List<Map<String, Any>> ?: emptyList()
            val kept = ArrayList<Map<String, Any>>(matches.size)
            var itemTruncated = false
            for (m in matches) {
                val estChars = (m["path"]?.toString()?.length ?: 0) +
                    (m["snippet"]?.toString()?.length ?: 0) + 48
                if (usedChars + estChars > maxTotalChars) {
                    budgetTruncated = true
                    itemTruncated = true
                    break
                }
                usedChars += estChars
                kept.add(m)
            }
            val mutable = LinkedHashMap<String, Any>(res)
            mutable["matches"] = kept
            mutable["count"] = kept.size
            if (itemTruncated) mutable["budgetTruncated"] = true
            finalResults.add(mutable)
        }

        return mapOf(
            "queryCount" to specs.size,
            "maxTotalChars" to maxTotalChars,
            "usedChars" to usedChars,
            "budgetTruncated" to budgetTruncated,
            "results" to finalResults,
        )
    }

    private fun runSingleBatchSearch(
        spec: BatchSearchSpec,
        tier: PermissionTier,
        deadlineNs: Long,
    ): Map<String, Any> {
        val root = resolvePath(spec.path, tier)
        require(root.exists() && root.isDirectory) { "Directory not found: ${root.path}" }

        val needle = if (spec.caseSensitive) spec.query else spec.query.lowercase(Locale.ROOT)
        val matches = ArrayList<Map<String, Any>>()
        val stack = ArrayDeque<File>()
        stack.add(root)
        var scannedFiles = 0
        var timedOut = false

        while (stack.isNotEmpty() && scannedFiles < MAX_SEARCH_SCAN_FILES && matches.size < spec.maxResults) {
            if (System.nanoTime() >= deadlineNs || Thread.currentThread().isInterrupted) {
                timedOut = true
                break
            }
            val dir = stack.removeLast()
            val files = dir.listFiles() ?: continue
            for (f in files) {
                if (System.nanoTime() >= deadlineNs || Thread.currentThread().isInterrupted) {
                    timedOut = true
                    break
                }
                if (f.isDirectory) {
                    if (!SKIP_SEARCH_DIRS.contains(f.name) && !f.name.startsWith(".")) {
                        stack.add(f)
                    }
                    continue
                }
                scannedFiles++
                if (scannedFiles > MAX_SEARCH_SCAN_FILES || matches.size >= spec.maxResults) break

                val fileNameToCheck = if (spec.caseSensitive) f.name else f.name.lowercase(Locale.ROOT)
                if (fileNameToCheck.contains(needle)) {
                    matches.add(
                        mapOf(
                            "path" to f.canonicalPath,
                            "matchType" to "filename",
                            "line" to 0,
                            "snippet" to f.name,
                        ),
                    )
                    if (matches.size >= spec.maxResults) break
                }

                if (spec.searchContent && isSearchableTextFile(f)) {
                    try {
                        BufferedReader(
                            InputStreamReader(FileInputStream(f), StandardCharsets.UTF_8),
                            8192,
                        ).use { br ->
                            var lineNo = 0
                            while (matches.size < spec.maxResults) {
                                if ((lineNo and 0x3F) == 0 && (System.nanoTime() >= deadlineNs || Thread.currentThread().isInterrupted)) {
                                    timedOut = true
                                    break
                                }
                                val line = br.readLine() ?: break
                                lineNo++
                                val hay = if (spec.caseSensitive) line else line.lowercase(Locale.ROOT)
                                if (hay.contains(needle)) {
                                    matches.add(
                                        mapOf(
                                            "path" to f.canonicalPath,
                                            "matchType" to "content",
                                            "line" to lineNo,
                                            "snippet" to line.trim().take(200),
                                        ),
                                    )
                                    break
                                }
                            }
                        }
                    } catch (_: Exception) {
                        // Ignore unreadable files
                    }
                }
            }
        }

        val out = LinkedHashMap<String, Any>()
        out["query"] = spec.query
        out["path"] = root.canonicalPath
        out["ok"] = !timedOut
        if (timedOut) out["timeout"] = true
        out["scannedFiles"] = scannedFiles
        out["count"] = matches.size
        out["matches"] = matches
        return out
    }

    private fun execFsWrite(args: JSONObject, tier: PermissionTier): Map<String, Any> {
        val rawPath = argString(args, "path", "")
        require(rawPath.isNotEmpty()) { "path is required" }
        val content = argString(args, "content", "")
        val append = argBoolean(args, "append", false)
        val file = resolvePath(rawPath, tier)
        file.parentFile?.let { if (!it.exists()) it.mkdirs() }

        if (append) {
            FileOutputStream(file, true).use { fos ->
                fos.write(content.toByteArray(StandardCharsets.UTF_8))
                fos.flush()
            }
        } else {
            atomicWriteText(file, content)
        }
        invalidateDirCache(file.parentFile)
        return mapOf(
            "path" to file.canonicalPath,
            "bytesWritten" to content.toByteArray(StandardCharsets.UTF_8).size,
            "append" to append,
            "sizeBytes" to file.length(),
        )
    }

    private fun execFsPatch(args: JSONObject, tier: PermissionTier): Map<String, Any> {
        val rawPath = argString(args, "path", "")
        val oldText = argString(args, "old_text", "")
        val newText = argString(args, "new_text", "")
        val replaceAll = argBoolean(args, "replace_all", false)
        require(rawPath.isNotEmpty() && oldText.isNotEmpty()) { "path and old_text are required" }

        val file = resolvePath(rawPath, tier)
        require(file.exists() && file.isFile) { "File not found: ${file.path}" }
        val original = file.readText(StandardCharsets.UTF_8)
        val idx = original.indexOf(oldText)
        require(idx >= 0) { "old_text not found in ${file.name}" }

        val (updated, replacements) = if (replaceAll) {
            var count = 0
            var pos = 0
            while (true) {
                val found = original.indexOf(oldText, pos)
                if (found < 0) break
                count++
                pos = found + oldText.length
            }
            original.replace(oldText, newText) to count
        } else {
            original.replaceFirst(oldText, newText) to 1
        }

        val oldLines = original.split("\n")
        val newLines = updated.split("\n")
        val maxLen = maxOf(oldLines.size, newLines.size)
        var changedLines = 0
        for (i in 0 until maxLen) {
            if (oldLines.getOrNull(i) != newLines.getOrNull(i)) changedLines++
        }

        atomicWriteText(file, updated)
        invalidateDirCache(file.parentFile)

        return mapOf(
            "path" to file.canonicalPath,
            "replacements" to replacements,
            "changedLines" to changedLines,
            "oldLineCount" to oldLines.size,
            "newLineCount" to newLines.size,
        )
    }

    private fun execFsMkdir(args: JSONObject, tier: PermissionTier): Map<String, Any> {
        val rawPath = argString(args, "path", "")
        require(rawPath.isNotEmpty()) { "path is required" }
        val dir = resolvePath(rawPath, tier)
        val created = if (dir.exists()) false else dir.mkdirs()
        invalidateDirCache(dir.parentFile)
        invalidateDirCache(dir)
        return mapOf("path" to dir.canonicalPath, "created" to created, "exists" to dir.exists())
    }

    private fun execFsMove(args: JSONObject, tier: PermissionTier): Map<String, Any> {
        val srcRaw = argString(args, "source", "")
        val dstRaw = argString(args, "destination", "")
        val overwrite = argBoolean(args, "overwrite", false)
        require(srcRaw.isNotEmpty() && dstRaw.isNotEmpty()) { "source and destination are required" }

        val src = resolvePath(srcRaw, tier)
        val dst = resolvePath(dstRaw, tier)
        require(src.exists()) { "Source not found: ${src.path}" }
        if (dst.exists()) {
            require(overwrite) { "Destination already exists: ${dst.path}" }
            dst.deleteRecursively()
        }
        dst.parentFile?.let { if (!it.exists()) it.mkdirs() }

        val moved = src.renameTo(dst)
        if (!moved) {
            copyPathZeroCopy(src, dst)
            src.deleteRecursively()
        }
        invalidateDirCache(src.parentFile)
        invalidateDirCache(dst.parentFile)
        return mapOf("source" to src.path, "destination" to dst.canonicalPath, "ok" to true)
    }

    private fun execFsCopy(args: JSONObject, tier: PermissionTier): Map<String, Any> {
        val srcRaw = argString(args, "source", "")
        val dstRaw = argString(args, "destination", "")
        val overwrite = argBoolean(args, "overwrite", false)
        require(srcRaw.isNotEmpty() && dstRaw.isNotEmpty()) { "source and destination are required" }

        val src = resolvePath(srcRaw, tier)
        val dst = resolvePath(dstRaw, tier)
        require(src.exists()) { "Source not found: ${src.path}" }
        if (dst.exists()) {
            require(overwrite) { "Destination already exists: ${dst.path}" }
            dst.deleteRecursively()
        }
        val bytesCopied = copyPathZeroCopy(src, dst)
        invalidateDirCache(dst.parentFile)
        return mapOf(
            "source" to src.canonicalPath,
            "destination" to dst.canonicalPath,
            "bytesCopied" to bytesCopied,
        )
    }

    private fun copyPathZeroCopy(src: File, dst: File): Long {
        if (src.isDirectory) {
            dst.mkdirs()
            var total = 0L
            for (child in src.listFiles().orEmpty()) {
                total += copyPathZeroCopy(child, File(dst, child.name))
            }
            return total
        }
        dst.parentFile?.let { if (!it.exists()) it.mkdirs() }
        FileInputStream(src).channel.use { inCh ->
            FileOutputStream(dst).channel.use { outCh ->
                val size = inCh.size()
                var transferred = 0L
                while (transferred < size) {
                    val n = inCh.transferTo(transferred, size - transferred, outCh)
                    if (n <= 0L) break
                    transferred += n
                }
                return transferred
            }
        }
    }

    private fun execFsZip(args: JSONObject, tier: PermissionTier): Map<String, Any> {
        val action = argString(args, "action", "").lowercase(Locale.ROOT)
        val srcRaw = argString(args, "source", "")
        val dstRaw = argString(args, "destination", "")
        require(srcRaw.isNotEmpty() && dstRaw.isNotEmpty()) { "source and destination are required" }

        val src = resolvePath(srcRaw, tier)
        val dst = resolvePath(dstRaw, tier)

        return when (action) {
            "compress" -> {
                require(src.exists()) { "Source not found: ${src.path}" }
                dst.parentFile?.let { if (!it.exists()) it.mkdirs() }
                var fileCount = 0
                val baseDir = if (src.isDirectory) src else src.parentFile ?: src
                val basePath = baseDir.canonicalPath
                ZipOutputStream(BufferedOutputStream(FileOutputStream(dst), 16_384)).use { zos ->
                    fun addEntry(f: File) {
                        if (f.canonicalPath == dst.canonicalPath) return
                        val rel = f.canonicalPath.removePrefix(basePath).trimStart(File.separatorChar)
                            .replace(File.separatorChar, '/')
                        if (f.isDirectory) {
                            if (rel.isNotEmpty()) {
                                zos.putNextEntry(ZipEntry("$rel/"))
                                zos.closeEntry()
                            }
                            f.listFiles().orEmpty().forEach { addEntry(it) }
                        } else {
                            val entryName = rel.ifEmpty { f.name }
                            zos.putNextEntry(ZipEntry(entryName))
                            BufferedInputStream(FileInputStream(f), 16_384).use { bis ->
                                bis.copyTo(zos, 16_384)
                            }
                            zos.closeEntry()
                            fileCount++
                        }
                    }
                    addEntry(src)
                }
                invalidateDirCache(dst.parentFile)
                mapOf(
                    "action" to "compress",
                    "archive" to dst.canonicalPath,
                    "filesArchived" to fileCount,
                    "sizeBytes" to dst.length(),
                )
            }
            "extract" -> {
                require(src.exists() && src.isFile) { "ZIP archive not found: ${src.path}" }
                if (!dst.exists()) dst.mkdirs()
                val canonicalRoot = dst.canonicalPath
                val rootPrefix = if (canonicalRoot.endsWith(File.separator)) canonicalRoot else canonicalRoot + File.separator
                var extractedFiles = 0
                var totalBytes = 0L

                ZipInputStream(BufferedInputStream(FileInputStream(src), 16_384)).use { zis ->
                    val buf = ByteArray(16_384)
                    while (true) {
                        val entry = zis.nextEntry ?: break
                        val outFile = File(dst, entry.name)
                        val canonicalOut = outFile.canonicalPath
                        // Strict ZipSlip path traversal protection
                        if (canonicalOut != canonicalRoot && !canonicalOut.startsWith(rootPrefix)) {
                            throw SecurityException("Blocked ZipSlip path traversal entry: ${entry.name}")
                        }
                        if (entry.isDirectory) {
                            outFile.mkdirs()
                        } else {
                            outFile.parentFile?.let { if (!it.exists()) it.mkdirs() }
                            BufferedOutputStream(FileOutputStream(outFile), 16_384).use { bos ->
                                while (true) {
                                    val r = zis.read(buf)
                                    if (r <= 0) break
                                    totalBytes += r
                                    if (totalBytes > MAX_ZIP_EXTRACT_BYTES) {
                                        throw SecurityException("ZIP extraction exceeded safety limit")
                                    }
                                    bos.write(buf, 0, r)
                                }
                            }
                            extractedFiles++
                        }
                        zis.closeEntry()
                    }
                }
                invalidateDirCache(dst)
                mapOf(
                    "action" to "extract",
                    "destination" to canonicalRoot,
                    "filesExtracted" to extractedFiles,
                    "totalBytes" to totalBytes,
                )
            }
            else -> throw IllegalArgumentException("action must be compress or extract")
        }
    }

    private fun execFsDelete(args: JSONObject, tier: PermissionTier): Map<String, Any> {
        val rawPath = argString(args, "path", "")
        val recursive = argBoolean(args, "recursive", false)
        require(rawPath.isNotEmpty()) { "path is required" }

        val target = resolvePath(rawPath, tier)
        require(target.exists()) { "Path not found: ${target.path}" }

        val canonical = target.canonicalPath
        require(
            canonical != workspaceDir.canonicalPath &&
                canonical != externalRootDir.canonicalPath &&
                canonical != "/",
        ) { "Refusing to delete root directory" }

        val deleted = if (target.isDirectory) {
            require(recursive || target.listFiles().isNullOrEmpty()) {
                "Directory is not empty; set recursive=true to delete"
            }
            target.deleteRecursively()
        } else {
            target.delete()
        }
        invalidateDirCache(target.parentFile)
        invalidateDirCache(target)
        return mapOf("path" to canonical, "deleted" to deleted)
    }

    // ==================== Device & System Tools ====================

    private fun execPhoneStatus(args: JSONObject, tier: PermissionTier): Map<String, Any> {
        val (calls, avgMs) = getStats()
        val forceRefresh = argBoolean(args, "force_refresh", false)
        val (deviceInfo, cached) = getCachedDeviceInfo(forceRefresh)
        return mapOf(
            "batteryPercent" to deviceBridge.getBatteryPercent(),
            "charging" to deviceBridge.isCharging(),
            "permissionTier" to tier.name,
            "permissionTierCode" to tier.code,
            "totalCalls" to calls,
            "avgLatencyMs" to avgMs,
            "deviceInfoCached" to cached,
            "device" to deviceInfo,
        )
    }

    private fun execPhoneDeviceSpec(args: JSONObject, tier: PermissionTier): Map<String, Any> {
        val startNs = System.nanoTime()
        val forceRefresh = argBoolean(args, "force_refresh", false)
        val requestedRaw = argStringList(args, "include")
            .map { it.lowercase(Locale.ROOT) }
            .distinct()
        val requested = if (requestedRaw.isEmpty()) DEFAULT_DEVICE_SPEC_SECTIONS else requestedRaw

        val futures = LinkedHashMap<String, Future<Map<String, Any>>>()
        for (section in requested) {
            futures[section] = ioPool.submit(
                Callable<Map<String, Any>> {
                    when (section) {
                        "device" -> {
                            val (info, cached) = getCachedDeviceInfo(forceRefresh)
                            val out = LinkedHashMap<String, Any>(info)
                            out["cached"] = cached
                            out["permissionTier"] = tier.name
                            out["permissionTierCode"] = tier.code
                            out
                        }
                        "battery" -> mapOf(
                            "batteryPercent" to deviceBridge.getBatteryPercent(),
                            "charging" to deviceBridge.isCharging(),
                        )
                        "storage" -> execPhoneStorage()
                        "network" -> probeNetworkInterfaces()
                        "clipboard" -> {
                            val text = deviceBridge.getClipboard()
                            mapOf(
                                "length" to text.length,
                                "preview" to text.take(512),
                                "truncated" to (text.length > 512),
                            )
                        }
                        else -> mapOf("supported" to false, "error" to "Unknown section: $section")
                    }
                },
            )
        }

        val deadlineNs = startNs + PROBE_SECTION_TIMEOUT_MS * 1_000_000L
        val sections = LinkedHashMap<String, Any>()
        for ((section, future) in futures) {
            val remainingMs = ((deadlineNs - System.nanoTime()) / 1_000_000L).coerceAtLeast(1L)
            sections[section] = try {
                future.get(remainingMs, TimeUnit.MILLISECONDS)
            } catch (_: TimeoutException) {
                future.cancel(true)
                mapOf("timeout" to true)
            } catch (e: Exception) {
                val cause = e.cause ?: e
                mapOf("error" to (cause.message ?: cause.javaClass.simpleName))
            }
        }

        val elapsedMs = ((System.nanoTime() - startNs) / 1_000_000L).coerceAtLeast(0L)
        return mapOf(
            "requested" to requested,
            "elapsedMs" to elapsedMs,
            "sections" to sections,
        )
    }

    private fun probeNetworkInterfaces(): Map<String, Any> {
        val interfaces = ArrayList<Map<String, Any>>()
        try {
            val en = NetworkInterface.getNetworkInterfaces()
            while (en != null && en.hasMoreElements()) {
                val nif = en.nextElement()
                if (!nif.isUp || nif.isLoopback) continue
                val ipv4 = ArrayList<String>()
                val ipv6 = ArrayList<String>()
                val addrs = nif.inetAddresses
                while (addrs.hasMoreElements()) {
                    val addr = addrs.nextElement()
                    if (addr.isLoopbackAddress) continue
                    val host = addr.hostAddress?.substringBefore('%') ?: continue
                    if (addr is Inet4Address) ipv4.add(host) else ipv6.add(host)
                }
                if (ipv4.isNotEmpty() || ipv6.isNotEmpty()) {
                    interfaces.add(
                        mapOf(
                            "name" to nif.name,
                            "ipv4" to ipv4,
                            "ipv6" to ipv6,
                        ),
                    )
                }
            }
        } catch (e: Exception) {
            return mapOf(
                "hasActiveInterface" to false,
                "error" to (e.message ?: e.javaClass.simpleName),
            )
        }
        return mapOf(
            "hasActiveInterface" to interfaces.isNotEmpty(),
            "interfaceCount" to interfaces.size,
            "interfaces" to interfaces,
        )
    }

    private fun getCachedDeviceInfo(forceRefresh: Boolean): Pair<Map<String, Any>, Boolean> {
        val nowNs = System.nanoTime()
        if (!forceRefresh) {
            val cached = deviceInfoCache.get()
            if (cached != null && (nowNs - cached.expiresAtNs) <= 0L) {
                return cached.value to true
            }
        }
        val fresh = deviceBridge.getDeviceInfo()
        deviceInfoCache.set(ProbeCacheEntry(nowNs + PROBE_CACHE_TTL_NS, fresh))
        return fresh to false
    }

    private fun getCachedAppList(query: String?, forceRefresh: Boolean): Pair<List<Map<String, String>>, Boolean> {
        val key = query.orEmpty().trim().lowercase(Locale.ROOT)
        val nowNs = System.nanoTime()
        if (!forceRefresh) {
            val cached = appListCache[key]
            if (cached != null && (nowNs - cached.expiresAtNs) <= 0L) {
                return cached.value to true
            }
        }
        val fresh = deviceBridge.listInstalledApps(query)
        appListCache[key] = ProbeCacheEntry(nowNs + PROBE_CACHE_TTL_NS, fresh)
        return fresh to false
    }

    private fun execPhoneStorage(): Map<String, Any> = mapOf(
        "workspacePath" to workspaceDir.canonicalPath,
        "workspaceFreeBytes" to workspaceDir.usableSpace,
        "workspaceTotalBytes" to workspaceDir.totalSpace,
        "externalRootPath" to externalRootDir.canonicalPath,
        "externalFreeBytes" to externalRootDir.usableSpace,
        "externalTotalBytes" to externalRootDir.totalSpace,
    )

    private fun execPhoneNotify(args: JSONObject): Map<String, Any> {
        val title = argString(args, "title", "PocketMCP")
        val body = argString(args, "body", "")
        require(body.isNotEmpty()) { "body is required" }
        return mapOf("ok" to deviceBridge.showNotification(title, body))
    }

    private fun execPhoneOpenUrl(args: JSONObject): Map<String, Any> {
        val url = argString(args, "url", "")
        require(
            url.startsWith("https://", ignoreCase = true) ||
                url.startsWith("http://", ignoreCase = true),
        ) { "Only http:// and https:// URLs are permitted" }
        return mapOf("ok" to deviceBridge.openUrl(url), "url" to url)
    }

    private fun execSystemCmd(args: JSONObject, tier: PermissionTier): Map<String, Any> {
        val cmd = argString(args, "command", "")
        require(cmd.isNotEmpty()) { "command is required" }
        for (pattern in DESTRUCTIVE_CMD_PATTERNS) {
            if (pattern.containsMatchIn(cmd)) {
                throw SecurityException("Blocked destructive command matching safety rule")
            }
        }
        val timeoutSec = argLong(args, "timeout_sec", 15L).coerceIn(1L, 60L)
        val cwdRaw = argString(args, "cwd", "")
        val workDir = if (cwdRaw.isEmpty()) workspaceDir else resolvePath(cwdRaw, tier)

        val pb = ProcessBuilder("/system/bin/sh", "-c", cmd)
            .directory(workDir)
            .redirectErrorStream(true)
        // Fallback to /bin/sh on non-Android JVM unit tests
        if (!File("/system/bin/sh").exists()) {
            pb.command("/bin/sh", "-c", cmd)
        }

        val process = pb.start()
        val outputSb = StringBuilder()
        val readerThread = Thread {
            try {
                BufferedReader(InputStreamReader(process.inputStream, StandardCharsets.UTF_8)).use { br ->
                    val buf = CharArray(4096)
                    while (true) {
                        val n = br.read(buf)
                        if (n <= 0) break
                        if (outputSb.length < MAX_CMD_OUTPUT_CHARS) {
                            val take = minOf(n, MAX_CMD_OUTPUT_CHARS - outputSb.length)
                            outputSb.append(buf, 0, take)
                        }
                    }
                }
            } catch (_: Exception) {
            }
        }
        readerThread.start()

        val finished = process.waitFor(timeoutSec, TimeUnit.SECONDS)
        if (!finished) {
            process.destroyForcibly()
        }
        readerThread.join(1000L)

        return mapOf(
            "exitCode" to if (finished) process.exitValue() else -1,
            "timedOut" to !finished,
            "output" to outputSb.toString(),
        )
    }

    // ==================== Path Resolution, Cache & Utilities ====================

    private fun resolvePath(rawPath: String, tier: PermissionTier): File {
        val trimmed = rawPath.trim()
        if (tier == PermissionTier.FULL_ACCESS) {
            if (trimmed.isEmpty()) return externalRootDir
            val f = File(trimmed)
            return if (f.isAbsolute) f.canonicalFile else File(externalRootDir, trimmed).canonicalFile
        }
        // APPROVAL_REQUIRED and FILES_READ_WRITE are confined to workspaceDir
        val wsCanonical = workspaceDir.canonicalPath
        val wsPrefix = if (wsCanonical.endsWith(File.separator)) wsCanonical else wsCanonical + File.separator
        val candidate = if (trimmed.isEmpty()) {
            workspaceDir
        } else {
            val f = File(trimmed)
            if (f.isAbsolute) f else File(workspaceDir, trimmed)
        }.canonicalFile
        val candPath = candidate.path
        if (candPath != wsCanonical && !candPath.startsWith(wsPrefix)) {
            throw SecurityException("Path escapes workspace sandbox in ${tier.code}: $trimmed")
        }
        return candidate
    }

    private fun invalidateDirCache(dir: File?) {
        if (dir == null) return
        val keyPrefix = try {
            dir.canonicalPath + "|"
        } catch (_: Exception) {
            return
        }
        dirCache.keys.removeIf { it.startsWith(keyPrefix) }
    }

    private fun atomicWriteText(target: File, content: String) {
        val parent = target.parentFile ?: workspaceDir
        if (!parent.exists()) parent.mkdirs()
        val tmp = File(parent, ".${target.name}.${System.nanoTime()}.tmp")
        tmp.writeText(content, StandardCharsets.UTF_8)
        if (!tmp.renameTo(target)) {
            target.writeText(content, StandardCharsets.UTF_8)
            tmp.delete()
        }
    }

    private fun isSearchableTextFile(file: File): Boolean {
        if (!file.isFile || !file.canRead()) return false
        val len = file.length()
        if (len <= 0L || len > MAX_SEARCH_FILE_BYTES) return false
        val ext = file.extension.lowercase(Locale.ROOT)
        if (BINARY_EXTENSIONS.contains(ext)) return false
        return try {
            FileInputStream(file).use { fis ->
                val sample = ByteArray(minOf(len.toInt(), 512))
                val read = fis.read(sample)
                for (i in 0 until read) {
                    if (sample[i] == 0.toByte()) return false
                }
                true
            }
        } catch (_: Exception) {
            false
        }
    }

    private fun computeFileSha256(file: File): String {
        val md = MessageDigest.getInstance("SHA-256")
        BufferedInputStream(FileInputStream(file), 16_384).use { bis ->
            val buf = ByteArray(16_384)
            while (true) {
                val n = bis.read(buf)
                if (n <= 0) break
                md.update(buf, 0, n)
            }
        }
        return md.digest().joinToString("") { "%02x".format(it) }
    }

    // ==================== Tolerant Parameter Parsers ====================

    private fun argString(args: JSONObject, key: String, default: String): String {
        if (!args.has(key) || args.isNull(key)) return default
        return args.opt(key)?.toString() ?: default
    }

    private fun argInt(args: JSONObject, key: String, default: Int): Int {
        if (!args.has(key) || args.isNull(key)) return default
        return when (val v = args.opt(key)) {
            is Number -> v.toInt()
            is String -> v.trim().toIntOrNull() ?: v.trim().toDoubleOrNull()?.toInt() ?: default
            else -> default
        }
    }

    private fun argLong(args: JSONObject, key: String, default: Long): Long {
        if (!args.has(key) || args.isNull(key)) return default
        return when (val v = args.opt(key)) {
            is Number -> v.toLong()
            is String -> v.trim().toLongOrNull() ?: v.trim().toDoubleOrNull()?.toLong() ?: default
            else -> default
        }
    }

    private fun argBoolean(args: JSONObject, key: String, default: Boolean): Boolean {
        if (!args.has(key) || args.isNull(key)) return default
        return when (val v = args.opt(key)) {
            is Boolean -> v
            is Number -> v.toInt() != 0
            is String -> when (v.trim().lowercase(Locale.ROOT)) {
                "true", "1", "yes", "on" -> true
                "false", "0", "no", "off" -> false
                else -> default
            }
            else -> default
        }
    }

    private fun argStringList(args: JSONObject, key: String): List<String> {
        if (!args.has(key) || args.isNull(key)) return emptyList()
        return when (val v = args.opt(key)) {
            is JSONArray -> (0 until v.length()).mapNotNull { i ->
                if (v.isNull(i)) return@mapNotNull null
                when (val elem = v.opt(i)) {
                    is String -> elem.trim().takeIf { it.isNotEmpty() }
                    else -> null
                }
            }
            is String -> v.split(",", "\n").map { it.trim() }.filter { it.isNotEmpty() }
            else -> emptyList()
        }
    }

    private fun buildApprovalSummary(toolName: String, args: JSONObject): String {
        val safe = sanitizeJson(args).toString()
        val preview = if (safe.length > 140) safe.substring(0, 140) + "..." else safe
        return "$toolName $preview"
    }

    private fun appendAuditLog(
        actor: String,
        tier: PermissionTier,
        toolName: String,
        arguments: JSONObject,
        ok: Boolean,
        latencyMs: Long,
        error: String?,
    ) {
        try {
            val day = SimpleDateFormat("yyyy-MM-dd", Locale.US).format(Date())
            val file = File(auditDir, "audit-$day.jsonl")
            val entry = JSONObject()
                .put("ts", System.currentTimeMillis())
                .put("actor", actor)
                .put("tier", tier.code)
                .put("tool", toolName)
                .put("ok", ok)
                .put("latencyMs", latencyMs)
                .put("args", sanitizeJson(arguments))
            if (error != null) entry.put("error", error)
            synchronized(auditDir) {
                FileOutputStream(file, true).use { fos ->
                    fos.write((entry.toString() + "\n").toByteArray(StandardCharsets.UTF_8))
                }
            }
        } catch (_: Exception) {
            // Never fail tool execution due to audit I/O
        }
    }

    private fun sanitizeJson(obj: JSONObject): JSONObject {
        val out = JSONObject()
        val keys = obj.keys()
        while (keys.hasNext()) {
            val k = keys.next()
            val lower = k.lowercase(Locale.ROOT)
            if (lower.contains("token") || lower.contains("secret") || lower.contains("password") || lower.contains("auth")) {
                out.put(k, "***")
            } else {
                val v = obj.opt(k)
                if (v is String && v.length > 200) {
                    out.put(k, v.substring(0, 200) + "...(${v.length} chars)")
                } else {
                    out.put(k, v)
                }
            }
        }
        return out
    }

    private fun mcpSuccess(payload: Any): JSONObject {
        val text = when (payload) {
            is JSONObject -> payload.toString()
            is JSONArray -> payload.toString()
            else -> payload.toString()
        }
        return JSONObject()
            .put("isError", false)
            .put("content", JSONArray().put(JSONObject().put("type", "text").put("text", text)))
    }

    private fun mcpError(message: String): JSONObject =
        JSONObject()
            .put("isError", true)
            .put("content", JSONArray().put(JSONObject().put("type", "text").put("text", message)))

    private fun toJsonValue(value: Any?): Any = when (value) {
        null -> JSONObject.NULL
        is JSONObject, is JSONArray, is String, is Number, is Boolean -> value
        is Map<*, *> -> {
            val obj = JSONObject()
            for ((k, v) in value) {
                if (k != null) obj.put(k.toString(), toJsonValue(v))
            }
            obj
        }
        is Collection<*> -> {
            val arr = JSONArray()
            for (item in value) arr.put(toJsonValue(item))
            arr
        }
        else -> value.toString()
    }

    private fun prop(type: String, description: String): Map<String, Any> =
        mapOf("type" to type, "description" to description)

    private fun toolSchema(
        name: String,
        description: String,
        properties: Map<String, Any>,
        required: List<String>,
    ): Map<String, Any> = mapOf(
        "name" to name,
        "description" to description,
        "inputSchema" to mapOf(
            "type" to "object",
            "properties" to properties,
            "required" to required,
        ),
    )

    companion object {
        private const val DIR_CACHE_TTL_MS = 3_000L
        private const val PROBE_CACHE_TTL_MS = 60_000L
        private const val PROBE_CACHE_TTL_NS = PROBE_CACHE_TTL_MS * 1_000_000L
        private const val DEFAULT_APPROVAL_TIMEOUT_SEC = 30
        private const val MAX_BATCH_READ_FILES = 20
        private const val MAX_BATCH_SEARCH_QUERIES = 8
        private const val DEFAULT_BATCH_SEARCH_MAX_CHARS = 60_000
        private const val BATCH_QUERY_TIMEOUT_MS = 2_500L
        private const val IO_BATCH_TIMEOUT_MS = 15_000L
        private const val PROBE_SECTION_TIMEOUT_MS = 2_500L
        private const val MAX_SEARCH_SCAN_FILES = 4_000
        private const val MAX_SEARCH_FILE_BYTES = 2L * 1024 * 1024
        private const val MAX_ZIP_EXTRACT_BYTES = 128L * 1024 * 1024
        private const val MAX_CMD_OUTPUT_CHARS = 32_768
        private val DEFAULT_DEVICE_SPEC_SECTIONS = listOf(
            "device", "battery", "storage", "network", "clipboard",
        )

        private val HIGH_IMPACT_TOOLS = setOf(
            "fs_delete",
            "app_launch",
            "ui_action",
            "ui_wait_for",
            "phone_open_url",
            "system_cmd",
        )

        private val KNOWN_TOOLS = setOf(
            "fs_list", "fs_tree", "fs_read", "fs_batch_read", "fs_stat", "fs_search", "fs_search_batch",
            "fs_write", "fs_patch", "fs_mkdir", "fs_move", "fs_copy", "fs_zip", "fs_delete",
            "phone_status", "phone_device_spec", "phone_storage", "phone_notify", "phone_clipboard_get",
            "phone_clipboard_set", "phone_open_url", "phone_vibrate",
            "app_list", "app_launch", "ui_tree", "ui_action", "ui_wait_for",
            "system_cmd",
        )

        private val SKIP_SEARCH_DIRS = setOf(
            ".git", ".gradle", "build", "node_modules", "__pycache__", ".cache", ".idea",
        )

        private val BINARY_EXTENSIONS = setOf(
            "png", "jpg", "jpeg", "gif", "webp", "bmp", "ico", "mp3", "mp4", "mkv", "avi",
            "mov", "wav", "flac", "zip", "jar", "apk", "aab", "gz", "tar", "7z", "rar",
            "pdf", "so", "dex", "odex", "class", "bin", "exe", "dll", "ttf", "otf", "woff2",
        )

        private val DESTRUCTIVE_CMD_PATTERNS = listOf(
            Regex("""\brm\s+-[a-zA-Z]*r[a-zA-Z]*f[a-zA-Z]*\s+(/\*?|\*|/system\b|/data\b|/sdcard\b)(?=$|\s|/|;|&|\|)"""),
            Regex("""\brm\s+-[a-zA-Z]*f[a-zA-Z]*r[a-zA-Z]*\s+(/\*?|\*|/system\b|/data\b|/sdcard\b)(?=$|\s|/|;|&|\|)"""),
            Regex("""\bmkfs(\.[a-z0-9]+)?\b"""),
            Regex("""\bdd\s+.*\bof=/dev/"""),
            Regex("""\b(reboot|shutdown|poweroff|halt|fastboot)\b"""),
            Regex("""\b(wipe|factory_reset|format)\b"""),
            Regex(""":\(\)\s*\{"""),
            Regex(""">\s*/dev/block/"""),
        )
    }
}
