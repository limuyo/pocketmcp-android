package cc.limuyo.pocketmcp

import cc.limuyo.pocketmcp.mcp.McpHttpServer
import cc.limuyo.pocketmcp.model.PermissionTier
import cc.limuyo.pocketmcp.security.SecurityStore
import cc.limuyo.pocketmcp.tools.ApprovalCallback
import cc.limuyo.pocketmcp.tools.DeviceBridge
import cc.limuyo.pocketmcp.tools.ToolExecutor
import org.json.JSONArray
import org.json.JSONObject
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import java.io.BufferedInputStream
import java.io.BufferedOutputStream
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.FileOutputStream
import java.net.Socket
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.atomic.AtomicReference
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream

class CoreLogicTest {
    private lateinit var tempRoot: File
    private lateinit var securityDir: File
    private lateinit var workspaceDir: File
    private lateinit var externalDir: File
    private lateinit var auditDir: File
    private lateinit var secrets: MutableMap<String, String>
    private var fakeClockMs: Long = 1_700_000_000_000L

    @Before
    fun setUp() {
        SecurityStore.clearInstanceCache()
        tempRoot = Files.createTempDirectory("pocketmcp-v2-test-").toFile()
        securityDir = File(tempRoot, "pocketmcp_security").apply { mkdirs() }
        workspaceDir = File(tempRoot, "workspace").apply { mkdirs() }
        externalDir = File(tempRoot, "external").apply { mkdirs() }
        auditDir = File(tempRoot, "audit").apply { mkdirs() }
        secrets = mutableMapOf()
    }

    @After
    fun tearDown() {
        SecurityStore.clearInstanceCache()
        tempRoot.deleteRecursively()
    }

    private fun newStore(): SecurityStore = SecurityStore.getOrCreate(
        storageDir = securityDir,
        secretRead = { secrets[it] },
        secretWrite = { k, v -> secrets[k] = v },
        secretRemove = { secrets.remove(it) },
        clock = { fakeClockMs },
    )

    private fun fakeBridge(): DeviceBridge = object : DeviceBridge {
        private var clipboard = "initial-clip"
        override fun getBatteryPercent(): Int = 88
        override fun isCharging(): Boolean = true
        override fun getDeviceInfo(): Map<String, Any> = mapOf("model" to "TestPhone", "sdk" to 34)
        override fun showNotification(title: String, body: String): Boolean = true
        override fun getClipboard(): String = clipboard
        override fun setClipboard(text: String): Boolean {
            clipboard = text
            return true
        }
        override fun openUrl(url: String): Boolean = url.startsWith("http")
        override fun vibrate(durationMs: Long): Boolean = durationMs in 10..5000
        override fun listInstalledApps(query: String?): List<Map<String, String>> = listOf(
            mapOf("name" to "Settings", "package" to "com.android.settings"),
        ).filter { query == null || it["name"]!!.contains(query, ignoreCase = true) }
        override fun launchApp(target: String): Boolean = target.isNotBlank()
        override fun dumpUiTree(maxNodes: Int): String = "<root nodes=\"1\"/>"
        override fun runUiAction(action: String, args: Map<String, Any?>): String = "ok:$action"
        override fun waitForUiText(text: String, timeoutMs: Long): Map<String, Any> =
            mapOf("found" to true, "text" to text, "elapsedMs" to 12L)
    }

    private fun newExecutor(
        tierRef: AtomicReference<PermissionTier>,
        approvalCount: AtomicInteger = AtomicInteger(0),
        approveResult: Boolean = true,
    ): ToolExecutor = ToolExecutor(
        workspaceDir = workspaceDir,
        externalRootDir = externalDir,
        auditDir = auditDir,
        tierProvider = { tierRef.get() },
        approvalCallback = object : ApprovalCallback {
            override fun requestApproval(toolName: String, summary: String, timeoutSec: Int): Boolean {
                approvalCount.incrementAndGet()
                return approveResult
            }
        },
        deviceBridge = fakeBridge(),
    )

    @Test
    fun testAll28ToolsRegistered() {
        val executor = newExecutor(AtomicReference(PermissionTier.FULL_ACCESS))
        val tools = executor.listTools()
        val names = tools.map { it["name"].toString() }.toSet()
        assertEquals(28, tools.size)
        assertEquals(28, names.size)
        val expected = setOf(
            "fs_list", "fs_tree", "fs_read", "fs_batch_read", "fs_stat", "fs_search", "fs_search_batch",
            "fs_write", "fs_patch", "fs_mkdir", "fs_move", "fs_copy", "fs_zip", "fs_delete",
            "phone_status", "phone_storage", "phone_device_spec", "phone_notify", "phone_clipboard_get",
            "phone_clipboard_set", "phone_open_url", "phone_vibrate",
            "app_list", "app_launch", "ui_tree", "ui_action", "ui_wait_for",
            "system_cmd",
        )
        assertEquals(expected, names)
    }

    @Test
    fun testSecurityStoreSingletonHotSyncAndOAuthReplayRevocation() {
        val storeA = newStore()
        val storeB = newStore()
        assertSame(storeA, storeB)

        val token1 = storeA.initBearerToken()
        assertTrue(storeB.verifyBearerToken(token1))
        assertNotNull(storeB.verifyAnyToken(token1))

        // Reset on A is immediately visible on B with 0ms sync
        val token2 = storeA.initBearerToken()
        assertFalse(storeB.verifyBearerToken(token1))
        assertTrue(storeB.verifyBearerToken(token2))

        // Revoke on A immediately invalidates on B
        storeA.revokeAllTokens()
        assertFalse(storeB.verifyBearerToken(token2))
        assertNull(storeB.verifyAnyToken(token2))

        // Full OAuth 2.1 + PKCE S256 + 10s multi-tab refresh grace window + post-grace replay revocation
        val reg = storeA.registerClient("Claude", listOf("https://claude.ai/callback"), "10.0.0.1")
        assertTrue(reg.ok)
        val client = reg.value!!
        val verifier = "a".repeat(64)
        val challenge = SecurityStore.computePkceS256(verifier)
        val pairing = storeA.createPairingTransaction(
            clientId = client.clientId,
            redirectUri = "https://claude.ai/callback",
            state = "st1",
            codeChallenge = challenge,
            codeChallengeMethod = "S256",
            scope = "mcp:tools",
            resource = "https://mcp.limuyo.loc.cc/mcp",
        )
        assertTrue(pairing.ok)
        assertEquals(8, pairing.value!!.code.length)

        val approved = storeA.approvePairing(pairing.value!!.txId, pairing.value!!.code, "10.0.0.1")
        assertTrue(approved.ok)

        val tokenRes = storeA.exchangeAuthCode(
            code = approved.value!!.code,
            redirectUri = "https://claude.ai/callback",
            clientId = client.clientId,
            codeVerifier = verifier,
            resource = "https://mcp.limuyo.loc.cc/mcp",
        )
        assertTrue(tokenRes.ok)
        val pair1 = tokenRes.value!!
        assertNotNull(storeB.verifyAnyToken(pair1.accessToken))

        // Rotate refresh token
        val rotated = storeA.refreshAccessToken(pair1.refreshToken, client.clientId)
        assertTrue(rotated.ok)
        val pair2 = rotated.value!!
        assertNotNull(storeB.verifyAnyToken(pair2.accessToken))

        // Concurrent/multi-tab retry within 10s grace window succeeds without revoking pair2
        fakeClockMs += 5_000L
        val graceRetry = storeA.refreshAccessToken(pair1.refreshToken, client.clientId)
        assertTrue(graceRetry.ok)
        assertNotNull(storeB.verifyAnyToken(pair2.accessToken))

        // Replaying old refresh token AFTER 10s grace window revokes the entire familyId
        fakeClockMs += 11_000L
        val replay = storeA.refreshAccessToken(pair1.refreshToken, client.clientId)
        assertFalse(replay.ok)
        assertNull(storeB.verifyAnyToken(pair2.accessToken))
    }

    @Test
    fun testHttpKeepAliveSingleConnectionMultipleRequests() {
        val store = newStore()
        val bearer = store.initBearerToken()
        val executor = newExecutor(AtomicReference(PermissionTier.FULL_ACCESS))
        val observedCalls = AtomicLong(0L)
        val server = McpHttpServer(
            port = 0,
            publicUrl = "https://mcp.limuyo.loc.cc",
            securityStore = store,
            toolExecutor = executor,
            onMetrics = { calls, _ -> observedCalls.set(calls) },
        )
        server.start()
        try {
            val boundPort = server.getBoundPort()
            Socket("127.0.0.1", boundPort).use { socket ->
                socket.tcpNoDelay = true
                socket.soTimeout = 5000
                val out = BufferedOutputStream(socket.getOutputStream())
                val inp = BufferedInputStream(socket.getInputStream())

                // Request 1: initialize
                val r1 = sendRawHttp(
                    out,
                    inp,
                    "POST",
                    "/mcp",
                    bearer,
                    """{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}""",
                )
                assertEquals(200, r1.status)
                assertEquals("keep-alive", r1.headers["connection"]?.lowercase())
                assertTrue(r1.headers["keep-alive"]?.contains("max=200") == true)

                // Request 2 on SAME TCP connection: tools/list
                val r2 = sendRawHttp(
                    out,
                    inp,
                    "POST",
                    "/mcp",
                    bearer,
                    """{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}""",
                )
                assertEquals(200, r2.status)
                val toolsArr = JSONObject(r2.body).getJSONObject("result").getJSONArray("tools")
                assertEquals(28, toolsArr.length())

                // Request 3 on SAME TCP connection: tools/call phone_status
                val r3 = sendRawHttp(
                    out,
                    inp,
                    "POST",
                    "/mcp",
                    bearer,
                    """{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"phone_status","arguments":{}}}""",
                )
                assertEquals(200, r3.status)
                assertEquals(1L, observedCalls.get())
            }
        } finally {
            server.stop()
        }
    }

    @Test
    fun testHeadMcpWellKnownRoutesAndUnauthDiscoveryBurst() {
        val store = newStore()
        store.initBearerToken()
        val executor = newExecutor(AtomicReference(PermissionTier.FULL_ACCESS))
        val server = McpHttpServer(
            port = 0,
            publicUrl = "https://mcp.limuyo.loc.cc",
            securityStore = store,
            toolExecutor = executor,
        )
        server.start()
        try {
            val boundPort = server.getBoundPort()
            Socket("127.0.0.1", boundPort).use { socket ->
                socket.tcpNoDelay = true
                socket.soTimeout = 5000
                val out = BufferedOutputStream(socket.getOutputStream())
                val inp = BufferedInputStream(socket.getInputStream())

                // HEAD /mcp returns 200 with MCP-Protocol-Version header
                val headResp = sendRawHttp(out, inp, "HEAD", "/mcp", null, "")
                assertEquals(200, headResp.status)
                assertFalse(headResp.headers["mcp-protocol-version"].isNullOrBlank())

                // All 5 .well-known discovery endpoints return 200 JSON
                val wellKnownRoutes = listOf(
                    "/.well-known/oauth-protected-resource",
                    "/.well-known/oauth-protected-resource/mcp",
                    "/.well-known/oauth-authorization-server",
                    "/.well-known/oauth-authorization-server/mcp",
                    "/.well-known/openid-configuration",
                )
                for (route in wellKnownRoutes) {
                    val r = sendRawHttp(out, inp, "GET", route, null, "")
                    assertEquals("Expected 200 for $route", 200, r.status)
                    val parsed = JSONObject(r.body)
                    assertTrue("Expected non-empty JSON for $route", parsed.length() > 0)
                }

                // Unauthenticated /mcp discovery burst (25 requests) must return 401 + WWW-Authenticate, NEVER 429
                for (i in 1..25) {
                    val r = sendRawHttp(
                        out,
                        inp,
                        "POST",
                        "/mcp",
                        null,
                        """{"jsonrpc":"2.0","id":$i,"method":"initialize","params":{}}""",
                    )
                    assertEquals("Burst request $i should be 401, not 429", 401, r.status)
                    assertTrue(
                        "Burst request $i missing WWW-Authenticate",
                        r.headers["www-authenticate"]?.contains("Bearer") == true,
                    )
                }
            }
        } finally {
            server.stop()
        }
    }

    @Test
    fun testFastFileEngineBatchReadTreeCopyMoveZipAndZipSlip() {
        val executor = newExecutor(AtomicReference(PermissionTier.FILES_READ_WRITE))

        // Write 3 files
        for (i in 1..3) {
            val res = executor.execute(
                "fs_write",
                JSONObject().put("path", "dirA/file$i.txt").put("content", "line1-$i\nline2-$i"),
                "tester",
            )
            assertFalse(res.getBoolean("isError"))
        }

        // fs_tree
        val treeRes = executor.execute("fs_tree", JSONObject().put("path", "").put("max_depth", "3"), "tester")
        assertFalse(treeRes.getBoolean("isError"))
        val treeText = JSONObject(treeRes.getJSONArray("content").getJSONObject(0).getString("text")).getString("tree")
        assertTrue(treeText.contains("dirA/"))
        assertTrue(treeText.contains("file1.txt"))

        // fs_batch_read
        val batchRes = executor.execute(
            "fs_batch_read",
            JSONObject().put("paths", JSONArray(listOf("dirA/file1.txt", "dirA/file2.txt", "dirA/file3.txt"))),
            "tester",
        )
        assertFalse(batchRes.getBoolean("isError"))
        val batchJson = JSONObject(batchRes.getJSONArray("content").getJSONObject(0).getString("text"))
        assertEquals(3, batchJson.getInt("count"))

        // fs_copy (zero-copy FileChannel)
        val copyRes = executor.execute(
            "fs_copy",
            JSONObject().put("source", "dirA/file1.txt").put("destination", "dirB/copied.txt"),
            "tester",
        )
        assertFalse(copyRes.getBoolean("isError"))
        assertTrue(File(workspaceDir, "dirB/copied.txt").exists())

        // fs_move
        val moveRes = executor.execute(
            "fs_move",
            JSONObject().put("source", "dirB/copied.txt").put("destination", "dirB/moved.txt"),
            "tester",
        )
        assertFalse(moveRes.getBoolean("isError"))
        assertFalse(File(workspaceDir, "dirB/copied.txt").exists())
        assertTrue(File(workspaceDir, "dirB/moved.txt").exists())

        // fs_zip compress & extract
        val zipRes = executor.execute(
            "fs_zip",
            JSONObject().put("action", "compress").put("source", "dirA").put("destination", "out.zip"),
            "tester",
        )
        assertFalse(zipRes.getBoolean("isError"))

        val unzipRes = executor.execute(
            "fs_zip",
            JSONObject().put("action", "extract").put("source", "out.zip").put("destination", "extracted"),
            "tester",
        )
        assertFalse(unzipRes.getBoolean("isError"))
        assertTrue(File(workspaceDir, "extracted/file1.txt").exists())

        // ZipSlip protection test
        val maliciousZip = File(workspaceDir, "evil.zip")
        ZipOutputStream(FileOutputStream(maliciousZip)).use { zos ->
            zos.putNextEntry(ZipEntry("../../escaped.txt"))
            zos.write("pwned".toByteArray(StandardCharsets.UTF_8))
            zos.closeEntry()
        }
        val slipRes = executor.execute(
            "fs_zip",
            JSONObject().put("action", "extract").put("source", "evil.zip").put("destination", "safe_out"),
            "tester",
        )
        assertTrue(slipRes.getBoolean("isError"))
        assertFalse(File(tempRoot, "escaped.txt").exists())
    }

    @Test
    fun testFsSearchBatchParallelBudgetAndPathJail() {
        val executor = newExecutor(AtomicReference(PermissionTier.FILES_READ_WRITE))
        executor.execute(
            "fs_write",
            JSONObject().put("path", "notes/alpha.txt").put("content", "alpha_token " + "x".repeat(400)),
            "tester",
        )
        executor.execute(
            "fs_write",
            JSONObject().put("path", "notes/beta.txt").put("content", "beta_token " + "y".repeat(400)),
            "tester",
        )

        val res = executor.execute(
            "fs_search_batch",
            JSONObject()
                .put("path", "notes")
                .put("queries", JSONArray(listOf("alpha_token", "beta_token")))
                .put("max_chars", 2000),
            "tester",
        )
        assertFalse(res.getBoolean("isError"))
        val payloadText = res.getJSONArray("content").getJSONObject(0).getString("text")
        assertTrue(payloadText.contains("alpha_token") || payloadText.contains("alpha.txt"))
        assertTrue(payloadText.contains("beta_token") || payloadText.contains("beta.txt"))

        // Tight char budget stays bounded
        val tightRes = executor.execute(
            "fs_search_batch",
            JSONObject()
                .put("path", "notes")
                .put("queries", JSONArray(listOf("alpha_token", "beta_token")))
                .put("max_chars", 256),
            "tester",
        )
        assertFalse(tightRes.getBoolean("isError"))
        val tightText = tightRes.getJSONArray("content").getJSONObject(0).getString("text")
        assertTrue(tightText.length <= 2048)

        // Path jail blocks directory traversal in FILES_READ_WRITE
        val jailRes = executor.execute(
            "fs_search_batch",
            JSONObject()
                .put("path", "../../etc")
                .put("queries", JSONArray(listOf("root"))),
            "tester",
        )
        assertTrue(jailRes.getBoolean("isError"))
    }

    @Test
    fun testPhoneDeviceSpecConcurrentOrientation() {
        val approvals = AtomicInteger(0)
        val executor = newExecutor(AtomicReference(PermissionTier.FILES_READ_WRITE), approvals)
        val res = executor.execute("phone_device_spec", JSONObject(), "tester")
        assertFalse(res.getBoolean("isError"))
        assertEquals(0, approvals.get())
        val text = res.getJSONArray("content").getJSONObject(0).getString("text")
        val spec = JSONObject(text)
        assertTrue(spec.length() >= 2)
        assertTrue(text.contains("TestPhone") || text.contains("battery") || text.contains("storage"))
    }

    @Test
    fun testThreeTierPermissionMatrixAndDestructiveCmdGuard() {
        val tierRef = AtomicReference(PermissionTier.APPROVAL_REQUIRED)
        val approvals = AtomicInteger(0)
        val executor = newExecutor(tierRef, approvals, approveResult = true)

        // Tier 1: APPROVAL_REQUIRED prompts even for phone_status
        executor.execute("phone_status", JSONObject(), "tester")
        assertEquals(1, approvals.get())

        // Tier 2: FILES_READ_WRITE auto-allows safe/file-rw tools, prompts for 6 high-impact tools
        tierRef.set(PermissionTier.FILES_READ_WRITE)
        approvals.set(0)
        executor.execute("phone_status", JSONObject(), "tester")
        executor.execute("fs_write", JSONObject().put("path", "t2.txt").put("content", "ok"), "tester")
        executor.execute("fs_read", JSONObject().put("path", "t2.txt"), "tester")
        executor.execute("phone_clipboard_get", JSONObject(), "tester")
        assertEquals(0, approvals.get())

        executor.execute("fs_delete", JSONObject().put("path", "t2.txt"), "tester")
        executor.execute("app_launch", JSONObject().put("target", "com.android.settings"), "tester")
        executor.execute("ui_action", JSONObject().put("action", "home"), "tester")
        executor.execute("ui_wait_for", JSONObject().put("text", "OK"), "tester")
        executor.execute("phone_open_url", JSONObject().put("url", "https://example.com"), "tester")
        executor.execute("system_cmd", JSONObject().put("command", "echo hi"), "tester")
        assertEquals(6, approvals.get())

        // Tier 3: FULL_ACCESS executes silently with 0 approval prompts
        tierRef.set(PermissionTier.FULL_ACCESS)
        approvals.set(0)
        executor.execute("app_launch", JSONObject().put("target", "com.android.settings"), "tester")
        executor.execute("system_cmd", JSONObject().put("command", "echo fast"), "tester")
        assertEquals(0, approvals.get())

        // Destructive command still blocked even in FULL_ACCESS
        val blocked = executor.execute("system_cmd", JSONObject().put("command", "rm -rf /"), "tester")
        assertTrue(blocked.getBoolean("isError"))
    }

    private data class RawHttpResponse(
        val status: Int,
        val headers: Map<String, String>,
        val body: String,
    )

    private fun sendRawHttp(
        out: BufferedOutputStream,
        inp: BufferedInputStream,
        method: String,
        path: String,
        bearer: String?,
        body: String,
    ): RawHttpResponse {
        val bodyBytes = body.toByteArray(StandardCharsets.UTF_8)
        val req = buildString {
            append("$method $path HTTP/1.1\r\n")
            append("Host: 127.0.0.1\r\n")
            if (bearer != null) {
                append("Authorization: Bearer $bearer\r\n")
            }
            if (bodyBytes.isNotEmpty()) {
                append("Content-Type: application/json\r\n")
            }
            append("Connection: keep-alive\r\n")
            append("Content-Length: ${bodyBytes.size}\r\n")
            append("\r\n")
        }
        out.write(req.toByteArray(StandardCharsets.UTF_8))
        if (bodyBytes.isNotEmpty()) {
            out.write(bodyBytes)
        }
        out.flush()

        val statusLine = readLine(inp)
        val status = statusLine.split(" ")[1].toInt()
        val headers = LinkedHashMap<String, String>()
        while (true) {
            val line = readLine(inp)
            if (line.isEmpty()) break
            val idx = line.indexOf(':')
            if (idx > 0) {
                headers[line.substring(0, idx).trim().lowercase()] = line.substring(idx + 1).trim()
            }
        }
        if (method.equals("HEAD", ignoreCase = true)) {
            return RawHttpResponse(status, headers, "")
        }
        val len = headers["content-length"]?.toIntOrNull() ?: 0
        val respBytes = ByteArray(len)
        var off = 0
        while (off < len) {
            val r = inp.read(respBytes, off, len - off)
            if (r == -1) break
            off += r
        }
        return RawHttpResponse(status, headers, String(respBytes, StandardCharsets.UTF_8))
    }

    private fun readLine(inp: BufferedInputStream): String {
        val baos = ByteArrayOutputStream()
        var prev = -1
        while (true) {
            val b = inp.read()
            if (b == -1) break
            if (b == '\n'.code) {
                val arr = baos.toByteArray()
                val end = if (prev == '\r'.code && arr.isNotEmpty()) arr.size - 1 else arr.size
                return String(arr, 0, end, StandardCharsets.UTF_8)
            }
            baos.write(b)
            prev = b
        }
        return baos.toString(StandardCharsets.UTF_8.name())
    }
}
