package cc.limuyo.pocketmcp.mcp

import cc.limuyo.pocketmcp.model.PairingRequest
import cc.limuyo.pocketmcp.security.AuthPrincipal
import cc.limuyo.pocketmcp.security.SecurityStore
import cc.limuyo.pocketmcp.tools.ToolExecutor
import org.json.JSONArray
import org.json.JSONObject
import java.io.BufferedInputStream
import java.io.BufferedOutputStream
import java.io.ByteArrayOutputStream
import java.io.EOFException
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.net.InetAddress
import java.net.ServerSocket
import java.net.Socket
import java.net.SocketException
import java.net.SocketTimeoutException
import java.net.URLDecoder
import java.net.URLEncoder
import java.nio.charset.StandardCharsets
import java.util.UUID
import java.util.concurrent.Callable
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.ExecutionException
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.TimeoutException
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference

class McpHttpServer(
    private val port: Int = 8765,
    private val publicUrl: String = "https://mcp.limuyo.loc.cc",
    private val securityStore: SecurityStore,
    private val toolExecutor: ToolExecutor,
    private val sseHeartbeatSec: Int = 25,
    private val onPairingCode: (PairingRequest) -> Unit = {},
    private val onMetrics: (Long, Long) -> Unit = { _, _ -> },
    private val onLog: (String) -> Unit = {},
) {
    private data class HttpRequest(
        val method: String,
        val path: String,
        val httpVersion: String,
        val query: Map<String, String>,
        val headers: Map<String, String>,
        val body: ByteArray,
    )

    private val running = AtomicBoolean(false)

    @Volatile
    private var serverSocket: ServerSocket? = null

    @Volatile
    private var acceptThread: Thread? = null

    @Volatile
    private var workerPool: ExecutorService? = null

    private val activeSessions = ConcurrentHashMap<String, Long>()
    private val normalizedBaseUrl = publicUrl.trim().trimEnd('/')

    // Bounded leak-proof SSE hub tracking
    private val sseHubLock = Any()
    private val sseGlobalCount = AtomicInteger(0)
    private val sseSessionSockets = ConcurrentHashMap<String, MutableSet<Socket>>()

    // Hot-path serialized JSON cache for tools/list result payload
    private val cachedToolsListResultJson = AtomicReference<String?>(null)

    fun start() {
        if (!running.compareAndSet(false, true)) return
        val loopback = InetAddress.getByName("127.0.0.1")
        val ss = ServerSocket().apply {
            reuseAddress = true
            bind(java.net.InetSocketAddress(loopback, port), 64)
        }
        serverSocket = ss
        val pool = Executors.newCachedThreadPool { r ->
            Thread(r, "pocketmcp-http-worker").apply { isDaemon = true }
        }
        workerPool = pool
        val thread = Thread({
            onLog("MCP HTTP/1.1 Keep-Alive server v$SERVER_VERSION listening on 127.0.0.1:${ss.localPort}")
            while (running.get()) {
                try {
                    val client = ss.accept()
                    pool.execute { handleConnection(client) }
                } catch (_: SocketException) {
                    if (!running.get()) break
                } catch (e: Exception) {
                    if (running.get()) {
                        onLog("Accept error: ${e.message}")
                    }
                }
            }
        }, "pocketmcp-http-accept").apply { isDaemon = true }
        acceptThread = thread
        thread.start()
    }

    fun stop() {
        if (!running.compareAndSet(true, false)) return
        closeAllSseStreams()
        try {
            serverSocket?.close()
        } catch (_: Exception) {
        }
        serverSocket = null
        workerPool?.shutdownNow()
        workerPool = null
        activeSessions.clear()
        cachedToolsListResultJson.set(null)
        onLog("MCP HTTP server stopped")
    }

    fun isRunning(): Boolean = running.get()

    fun getBoundPort(): Int = serverSocket?.localPort ?: port

    private fun handleConnection(socket: Socket) {
        try {
            socket.tcpNoDelay = true
            socket.soTimeout = KEEP_ALIVE_TIMEOUT_MS
            val input = BufferedInputStream(socket.getInputStream(), IO_BUFFER_SIZE)
            val output = BufferedOutputStream(socket.getOutputStream(), IO_BUFFER_SIZE)

            var handled = 0
            while (running.get() && handled < MAX_KEEP_ALIVE_REQUESTS) {
                val req = try {
                    readHttpRequest(input)
                } catch (_: SocketTimeoutException) {
                    break
                } catch (_: EOFException) {
                    break
                } catch (_: SocketException) {
                    break
                } ?: break

                handled++
                val keepAlive = shouldKeepAlive(req) && handled < MAX_KEEP_ALIVE_REQUESTS
                val remoteIp = extractClientIp(req, socket)

                // SSE stream takes over socket lifecycle with infinite timeout
                if (req.method == "GET" && req.path == "/mcp") {
                    handleMcpSse(socket, output, req, remoteIp)
                    return
                }

                val continueLoop = dispatchRequest(req, remoteIp, output, keepAlive)
                if (!continueLoop) {
                    break
                }
                output.flush()

                if (!keepAlive) {
                    break
                }
            }
        } catch (_: SocketTimeoutException) {
            // Normal idle keep-alive expiration
        } catch (_: EOFException) {
            // Normal peer close
        } catch (_: SocketException) {
            // Normal peer reset/close
        } catch (e: Exception) {
            onLog("HTTP handler error: ${e.message}")
        } finally {
            try {
                socket.close()
            } catch (_: Exception) {
            }
        }
    }

    private fun shouldKeepAlive(req: HttpRequest): Boolean {
        val conn = req.headers["connection"]?.lowercase() ?: ""
        return if (req.httpVersion.equals("HTTP/1.0", ignoreCase = true)) {
            conn.contains("keep-alive")
        } else {
            !conn.contains("close")
        }
    }

    private fun dispatchRequest(
        req: HttpRequest,
        remoteIp: String,
        out: OutputStream,
        keepAlive: Boolean,
    ): Boolean {
        if (req.method == "OPTIONS") {
            writeResponse(out, 204, "No Content", "text/plain", ByteArray(0), keepAlive = keepAlive)
            return true
        }

        when {
            req.method == "GET" && req.path == "/health" -> handleHealth(out, keepAlive)
            req.method == "GET" && (
                req.path == "/.well-known/oauth-protected-resource" ||
                    req.path == "/.well-known/oauth-protected-resource/mcp"
                ) -> handleProtectedResourceMetadata(out, keepAlive)
            req.method == "GET" && (
                req.path == "/.well-known/oauth-authorization-server" ||
                    req.path == "/.well-known/oauth-authorization-server/mcp" ||
                    req.path == "/.well-known/openid-configuration"
                ) -> handleAuthServerMetadata(out, keepAlive)
            req.method == "POST" && req.path == "/oauth/register" ->
                handleOAuthRegister(req, remoteIp, out, keepAlive)
            req.method == "GET" && req.path == "/oauth/authorize" ->
                handleOAuthAuthorize(req, out, keepAlive)
            req.method == "POST" && req.path == "/oauth/approve" ->
                handleOAuthApprove(req, remoteIp, out, keepAlive)
            req.method == "POST" && req.path == "/oauth/token" ->
                handleOAuthToken(req, out, keepAlive)
            req.method == "HEAD" && req.path == "/mcp" ->
                handleMcpHead(req, out, keepAlive)
            req.method == "POST" && req.path == "/mcp" ->
                return handleMcpPost(req, remoteIp, out, keepAlive)
            req.method == "DELETE" && req.path == "/mcp" ->
                handleMcpDelete(req, remoteIp, out, keepAlive)
            else -> writeJson(
                out,
                404,
                JSONObject().put("error", "not_found").put("path", req.path),
                keepAlive = keepAlive,
            )
        }
        return true
    }

    private fun handleHealth(out: OutputStream, keepAlive: Boolean) {
        val (calls, avgMs) = toolExecutor.getStats()
        val payload = JSONObject()
            .put("status", "ok")
            .put("service", "pocketmcp-android")
            .put("version", SERVER_VERSION)
            .put("protocolVersion", MCP_PROTOCOL_VERSION)
            .put("toolsCount", toolExecutor.listTools().size)
            .put("totalCalls", calls)
            .put("avgLatencyMs", avgMs)
            .put("activeSseStreams", sseGlobalCount.get())
            .put("keepAlive", true)
        writeJson(out, 200, payload, keepAlive = keepAlive)
    }

    private fun handleProtectedResourceMetadata(out: OutputStream, keepAlive: Boolean) {
        val payload = JSONObject()
            .put("resource", "$normalizedBaseUrl/mcp")
            .put("authorization_servers", JSONArray().put(normalizedBaseUrl))
            .put("bearer_methods_supported", JSONArray().put("header"))
            .put("scopes_supported", JSONArray().put("mcp:tools"))
        writeJson(out, 200, payload, keepAlive = keepAlive)
    }

    private fun handleAuthServerMetadata(out: OutputStream, keepAlive: Boolean) {
        val payload = JSONObject()
            .put("issuer", normalizedBaseUrl)
            .put("authorization_endpoint", "$normalizedBaseUrl/oauth/authorize")
            .put("token_endpoint", "$normalizedBaseUrl/oauth/token")
            .put("registration_endpoint", "$normalizedBaseUrl/oauth/register")
            .put("response_types_supported", JSONArray().put("code"))
            .put("grant_types_supported", JSONArray().put("authorization_code").put("refresh_token"))
            .put("token_endpoint_auth_methods_supported", JSONArray().put("none"))
            .put("code_challenge_methods_supported", JSONArray().put("S256"))
            .put("scopes_supported", JSONArray().put("mcp:tools"))
        writeJson(out, 200, payload, keepAlive = keepAlive)
    }

    private fun handleOAuthRegister(
        req: HttpRequest,
        remoteIp: String,
        out: OutputStream,
        keepAlive: Boolean,
    ) {
        val bodyJson = parseJsonObject(req.body)
            ?: return writeJson(
                out,
                400,
                JSONObject().put("error", "invalid_client_metadata").put("error_description", "Invalid JSON"),
                keepAlive = keepAlive,
            )
        val clientName = bodyJson.optString("client_name", "MCP Client")
        val urisArr = bodyJson.optJSONArray("redirect_uris") ?: JSONArray()
        val redirectUris = mutableListOf<String>()
        for (i in 0 until urisArr.length()) {
            urisArr.optString(i).takeIf { it.isNotBlank() }?.let { redirectUris.add(it) }
        }

        val result = securityStore.registerClient(clientName, redirectUris, remoteIp)
        if (!result.ok || result.value == null) {
            writeJson(
                out,
                result.httpStatus,
                JSONObject()
                    .put("error", result.errorCode ?: "invalid_client_metadata")
                    .put("error_description", result.errorDescription ?: "Registration failed"),
                keepAlive = keepAlive,
            )
            return
        }

        val client = result.value
        val resp = JSONObject()
            .put("client_id", client.clientId)
            .put("client_name", client.clientName)
            .put("redirect_uris", JSONArray(client.redirectUris))
            .put("token_endpoint_auth_method", "none")
            .put("grant_types", JSONArray().put("authorization_code").put("refresh_token"))
            .put("response_types", JSONArray().put("code"))
        writeJson(out, 201, resp, keepAlive = keepAlive)
    }

    private fun handleOAuthAuthorize(req: HttpRequest, out: OutputStream, keepAlive: Boolean) {
        val clientId = req.query["client_id"].orEmpty()
        val redirectUri = req.query["redirect_uri"].orEmpty()
        val responseType = req.query["response_type"].orEmpty()
        val codeChallenge = req.query["code_challenge"].orEmpty()
        val codeChallengeMethod = req.query["code_challenge_method"].orEmpty()
        val state = req.query["state"]
        val scope = req.query["scope"]
        val resource = req.query["resource"]

        if (responseType != "code") {
            writeHtml(out, 400, "<h3>Unsupported response_type (expected code)</h3>", keepAlive)
            return
        }

        val txResult = securityStore.createPairingTransaction(
            clientId = clientId,
            redirectUri = redirectUri,
            state = state,
            codeChallenge = codeChallenge,
            codeChallengeMethod = codeChallengeMethod,
            scope = scope,
            resource = resource,
        )
        if (!txResult.ok || txResult.value == null) {
            writeHtml(
                out,
                txResult.httpStatus,
                "<h3>Authorization error</h3><p>${escapeHtml(txResult.errorDescription ?: "Invalid request")}</p>",
                keepAlive,
            )
            return
        }

        val pairing = txResult.value
        onPairingCode(pairing)
        onLog("OAuth pairing requested by ${pairing.clientName}")

        val html = """
            <!doctype html>
            <html lang="en">
            <head>
              <meta charset="utf-8"/>
              <meta name="viewport" content="width=device-width,initial-scale=1"/>
              <title>PocketMCP Authorization</title>
              <style>
                body{font-family:system-ui,-apple-system,sans-serif;background:#f8fafc;color:#0f172a;display:flex;justify-content:center;align-items:center;min-height:100vh;margin:0;padding:16px;}
                .card{background:#fff;border:1px solid #e2e8f0;border-radius:16px;padding:28px;max-width:420px;width:100%;box-shadow:0 8px 24px rgba(15,23,42,.06);}
                h2{margin:0 0 8px;font-size:20px;}
                p{color:#475569;font-size:14px;line-height:1.5;}
                input{width:100%;box-sizing:border-box;padding:12px;font-size:18px;letter-spacing:3px;text-transform:uppercase;border:1px solid #cbd5e1;border-radius:10px;margin:14px 0;}
                button{width:100%;padding:12px;border:0;border-radius:10px;background:#0f172a;color:#fff;font-size:15px;font-weight:600;cursor:pointer;}
              </style>
            </head>
            <body>
              <div class="card">
                <h2>Authorize ${escapeHtml(pairing.clientName)}</h2>
                <p>Enter the 8-character pairing code currently shown in the PocketMCP Android app.</p>
                <form method="POST" action="/oauth/approve">
                  <input type="hidden" name="tx_id" value="${escapeHtml(pairing.txId)}"/>
                  <input type="text" name="pairing_code" placeholder="8-CHAR CODE" maxlength="16" required autofocus/>
                  <button type="submit">Approve Connection</button>
                </form>
              </div>
            </body>
            </html>
        """.trimIndent()
        writeHtml(out, 200, html, keepAlive)
    }

    private fun handleOAuthApprove(
        req: HttpRequest,
        remoteIp: String,
        out: OutputStream,
        keepAlive: Boolean,
    ) {
        val form = parseFormEncoded(req.body)
        val txId = form["tx_id"].orEmpty()
        val code = form["pairing_code"].orEmpty()

        val result = securityStore.approvePairing(txId, code, remoteIp)
        if (!result.ok || result.value == null) {
            writeHtml(
                out,
                result.httpStatus,
                "<h3>Pairing failed</h3><p>${escapeHtml(result.errorDescription ?: "Access denied")}</p>",
                keepAlive,
            )
            return
        }

        val approved = result.value
        val sep = if (approved.redirectUri.contains("?")) "&" else "?"
        val sb = StringBuilder(approved.redirectUri)
            .append(sep)
            .append("code=")
            .append(urlEncode(approved.code))
        if (!approved.state.isNullOrEmpty()) {
            sb.append("&state=").append(urlEncode(approved.state))
        }
        writeResponse(
            out = out,
            status = 302,
            reason = "Found",
            contentType = "text/plain; charset=utf-8",
            body = ByteArray(0),
            extraHeaders = mapOf("Location" to sb.toString()),
            keepAlive = keepAlive,
        )
    }

    private fun handleOAuthToken(req: HttpRequest, out: OutputStream, keepAlive: Boolean) {
        val contentType = req.headers["content-type"].orEmpty().lowercase()
        val params = if (contentType.contains("application/json")) {
            val obj = parseJsonObject(req.body) ?: JSONObject()
            val map = mutableMapOf<String, String>()
            val keys = obj.keys()
            while (keys.hasNext()) {
                val k = keys.next()
                map[k] = obj.optString(k, "")
            }
            map
        } else {
            parseFormEncoded(req.body)
        }

        val grantType = params["grant_type"].orEmpty()
        val result = when (grantType) {
            "authorization_code" -> securityStore.exchangeAuthCode(
                code = params["code"].orEmpty(),
                redirectUri = params["redirect_uri"].orEmpty(),
                clientId = params["client_id"].orEmpty(),
                codeVerifier = params["code_verifier"].orEmpty(),
                resource = params["resource"],
            )
            "refresh_token" -> securityStore.refreshAccessToken(
                refreshToken = params["refresh_token"].orEmpty(),
                clientId = params["client_id"],
            )
            else -> {
                writeJson(
                    out,
                    400,
                    JSONObject()
                        .put("error", "unsupported_grant_type")
                        .put("error_description", "Supported grants: authorization_code, refresh_token"),
                    keepAlive = keepAlive,
                )
                return
            }
        }

        if (!result.ok || result.value == null) {
            writeJson(
                out,
                result.httpStatus,
                JSONObject()
                    .put("error", result.errorCode ?: "invalid_grant")
                    .put("error_description", result.errorDescription ?: "Token exchange failed"),
                keepAlive = keepAlive,
            )
            return
        }

        val pair = result.value
        val payload = JSONObject()
            .put("access_token", pair.accessToken)
            .put("token_type", "Bearer")
            .put("expires_in", pair.expiresInSec)
            .put("refresh_token", pair.refreshToken)
            .put("scope", pair.scope)
        writeJson(
            out,
            200,
            payload,
            extraHeaders = mapOf("Cache-Control" to "no-store", "Pragma" to "no-cache"),
            keepAlive = keepAlive,
        )
    }

    private fun handleMcpHead(req: HttpRequest, out: OutputStream, keepAlive: Boolean) {
        val negotiatedVersion = negotiateProtocolVersion(req.headers["mcp-protocol-version"])
        val headers = LinkedHashMap<String, String>()
        headers["MCP-Protocol-Version"] = negotiatedVersion
        val incomingSession = sanitizeSessionId(req.headers["mcp-session-id"])
        if (incomingSession != null) {
            headers["Mcp-Session-Id"] = incomingSession
        }
        writeResponse(
            out = out,
            status = 200,
            reason = "OK",
            contentType = "application/json; charset=utf-8",
            body = ByteArray(0),
            extraHeaders = headers,
            keepAlive = keepAlive,
        )
    }

    private fun handleMcpPost(
        req: HttpRequest,
        remoteIp: String,
        out: OutputStream,
        keepAlive: Boolean,
    ): Boolean {
        val principal = authenticate(req, remoteIp, out, keepAlive) ?: return true
        val sessionId = resolveSessionId(req)
        var protocolVersion = negotiateProtocolVersion(req.headers["mcp-protocol-version"])

        fun mcpHeaders(version: String = protocolVersion): Map<String, String> = mapOf(
            "Mcp-Session-Id" to sessionId,
            "MCP-Protocol-Version" to version,
        )

        val rawBody = String(req.body, StandardCharsets.UTF_8).trim()
        if (rawBody.isEmpty()) {
            writeJson(
                out,
                400,
                jsonRpcError(JSONObject.NULL, -32700, "Empty JSON-RPC body"),
                extraHeaders = mcpHeaders(),
                keepAlive = keepAlive,
            )
            return true
        }

        if (rawBody.startsWith("[")) {
            val batch = try {
                JSONArray(rawBody)
            } catch (_: Exception) {
                writeJson(
                    out,
                    400,
                    jsonRpcError(JSONObject.NULL, -32700, "Malformed JSON-RPC batch"),
                    extraHeaders = mcpHeaders(),
                    keepAlive = keepAlive,
                )
                return true
            }
            val responses = JSONArray()
            for (i in 0 until batch.length()) {
                val item = batch.optJSONObject(i) ?: continue
                if (item.optString("method") == "initialize") {
                    val requestedVer = item.optJSONObject("params")?.optString("protocolVersion", "")
                    protocolVersion = negotiateProtocolVersion(requestedVer)
                }
                val res = handleJsonRpcObject(item, principal, protocolVersion)
                if (res != null) {
                    responses.put(res)
                }
            }
            if (responses.length() == 0) {
                writeResponse(
                    out,
                    202,
                    "Accepted",
                    "application/json; charset=utf-8",
                    ByteArray(0),
                    extraHeaders = mcpHeaders(),
                    keepAlive = keepAlive,
                )
            } else {
                val bytes = responses.toString().toByteArray(StandardCharsets.UTF_8)
                writeResponse(
                    out,
                    200,
                    "OK",
                    "application/json; charset=utf-8",
                    bytes,
                    extraHeaders = mcpHeaders(),
                    keepAlive = keepAlive,
                )
            }
            return true
        }

        val rpcObj = parseJsonObject(req.body)
            ?: run {
                writeJson(
                    out,
                    400,
                    jsonRpcError(JSONObject.NULL, -32700, "Malformed JSON-RPC object"),
                    extraHeaders = mcpHeaders(),
                    keepAlive = keepAlive,
                )
                return true
            }

        val method = rpcObj.optString("method", "")
        val hasId = rpcObj.has("id") && !rpcObj.isNull("id")

        if (method == "initialize") {
            val requestedVer = rpcObj.optJSONObject("params")?.optString("protocolVersion", "")
            protocolVersion = negotiateProtocolVersion(requestedVer)
        }

        // Hot-path sub-ms tools/list using pre-serialized cached JSON result
        if (method == "tools/list" && hasId) {
            val id = rpcObj.get("id")
            val cachedResult = getOrBuildToolsListResultJson()
            val payloadStr = buildString(cachedResult.length + 64) {
                append("{\"jsonrpc\":\"2.0\",\"id\":")
                append(serializeJsonId(id))
                append(",\"result\":")
                append(cachedResult)
                append('}')
            }
            writeResponse(
                out = out,
                status = 200,
                reason = "OK",
                contentType = "application/json; charset=utf-8",
                body = payloadStr.toByteArray(StandardCharsets.UTF_8),
                extraHeaders = mcpHeaders(),
                keepAlive = keepAlive,
            )
            return true
        }

        // Streamed tools/call with notifications/progress SSE heartbeat when requested
        if (method == "tools/call" && hasId && acceptsEventStream(req)) {
            val params = rpcObj.optJSONObject("params")
            val meta = params?.optJSONObject("_meta")
            val progressToken = if (meta != null && meta.has("progressToken") && !meta.isNull("progressToken")) {
                meta.get("progressToken")
            } else {
                null
            }
            if (progressToken != null) {
                return handleMcpToolCallStreamed(
                    rpc = rpcObj,
                    progressToken = progressToken,
                    principal = principal,
                    sessionId = sessionId,
                    protocolVersion = protocolVersion,
                    out = out,
                    keepAlive = keepAlive,
                )
            }
        }

        val responseObj = handleJsonRpcObject(rpcObj, principal, protocolVersion)
        if (responseObj == null) {
            writeResponse(
                out,
                202,
                "Accepted",
                "application/json; charset=utf-8",
                ByteArray(0),
                extraHeaders = mcpHeaders(),
                keepAlive = keepAlive,
            )
        } else {
            writeJson(
                out,
                200,
                responseObj,
                extraHeaders = mcpHeaders(),
                keepAlive = keepAlive,
            )
        }
        return true
    }

    private fun handleMcpToolCallStreamed(
        rpc: JSONObject,
        progressToken: Any,
        principal: AuthPrincipal,
        sessionId: String,
        protocolVersion: String,
        out: OutputStream,
        keepAlive: Boolean,
    ): Boolean {
        val id = rpc.get("id")
        val params = rpc.optJSONObject("params") ?: JSONObject()
        val toolName = params.optString("name", "")
        val arguments = params.optJSONObject("arguments") ?: JSONObject()

        if (toolName.isBlank()) {
            writeJson(
                out,
                200,
                jsonRpcError(id, -32602, "Missing tool name"),
                extraHeaders = mapOf(
                    "Mcp-Session-Id" to sessionId,
                    "MCP-Protocol-Version" to protocolVersion,
                ),
                keepAlive = keepAlive,
            )
            return true
        }

        val pool = workerPool
        if (pool == null || pool.isShutdown) {
            writeJson(
                out,
                503,
                jsonRpcError(id, -32603, "Server shutting down"),
                extraHeaders = mapOf(
                    "Mcp-Session-Id" to sessionId,
                    "MCP-Protocol-Version" to protocolVersion,
                ),
                keepAlive = false,
            )
            return false
        }

        val headerSb = StringBuilder(384)
            .append("HTTP/1.1 200 OK\r\n")
            .append("Content-Type: text/event-stream; charset=utf-8\r\n")
            .append("Cache-Control: no-cache, no-store\r\n")
            .append("Transfer-Encoding: chunked\r\n")
            .append("X-Accel-Buffering: no\r\n")
            .append("Mcp-Session-Id: ").append(sessionId).append("\r\n")
            .append("MCP-Protocol-Version: ").append(protocolVersion).append("\r\n")
            .append("Access-Control-Allow-Origin: *\r\n")
            .append("Access-Control-Expose-Headers: ").append(CORS_EXPOSE_HEADERS).append("\r\n")
            .append("Access-Control-Max-Age: 600\r\n")
            .append("Vary: Origin\r\n")
        if (keepAlive) {
            headerSb.append("Connection: keep-alive\r\n")
            headerSb.append("Keep-Alive: timeout=").append(KEEP_ALIVE_TIMEOUT_SEC)
                .append(", max=").append(MAX_KEEP_ALIVE_REQUESTS).append("\r\n")
        } else {
            headerSb.append("Connection: close\r\n")
        }
        headerSb.append("\r\n")

        val future = pool.submit(
            Callable {
                toolExecutor.execute(toolName, arguments, principal.actor)
            },
        )

        try {
            out.write(headerSb.toString().toByteArray(StandardCharsets.UTF_8))
            out.flush()

            var progress = 0
            var execResult: JSONObject? = null
            var execError: String? = null

            while (running.get()) {
                try {
                    execResult = future.get(PROGRESS_HEARTBEAT_MS, TimeUnit.MILLISECONDS)
                    break
                } catch (_: TimeoutException) {
                    progress++
                    val notification = JSONObject()
                        .put("jsonrpc", "2.0")
                        .put("method", "notifications/progress")
                        .put(
                            "params",
                            JSONObject()
                                .put("progressToken", progressToken)
                                .put("progress", progress),
                        )
                    writeChunk(out, "event: message\ndata: $notification\n\n")
                } catch (e: ExecutionException) {
                    execError = e.cause?.message ?: e.message ?: "Tool execution failed"
                    break
                } catch (_: InterruptedException) {
                    future.cancel(true)
                    return false
                }
            }

            if (!running.get() && execResult == null && execError == null) {
                future.cancel(true)
                return false
            }

            val finalPayload = if (execResult != null) {
                val (totalCalls, avgLatencyMs) = toolExecutor.getStats()
                onMetrics(totalCalls, avgLatencyMs)
                jsonRpcResult(id, execResult)
            } else {
                jsonRpcError(id, -32603, execError ?: "Tool execution failed")
            }

            writeChunk(out, "event: message\ndata: $finalPayload\n\n")
            out.write(CHUNK_TERMINATOR)
            out.flush()
            return keepAlive
        } catch (_: IOException) {
            future.cancel(true)
            return false
        }
    }

    private fun handleMcpSse(
        socket: Socket,
        out: OutputStream,
        req: HttpRequest,
        remoteIp: String,
    ) {
        val principal = authenticate(req, remoteIp, out, keepAlive = false) ?: run {
            try {
                out.flush()
            } catch (_: Exception) {
            }
            return
        }
        val sessionId = resolveSessionId(req)
        val protocolVersion = negotiateProtocolVersion(req.headers["mcp-protocol-version"])

        if (!acquireSseSlot(sessionId, socket)) {
            writeJson(
                out = out,
                status = 429,
                json = JSONObject()
                    .put("error", "too_many_requests")
                    .put("error_description", "SSE stream limit exceeded"),
                extraHeaders = mapOf(
                    "Retry-After" to "5",
                    "Mcp-Session-Id" to sessionId,
                    "MCP-Protocol-Version" to protocolVersion,
                ),
                keepAlive = false,
            )
            try {
                out.flush()
            } catch (_: Exception) {
            }
            return
        }

        try {
            onLog("SSE connected (${principal.authType}) session=${sessionId.take(8)} active=${sseGlobalCount.get()}")

            // Switch socket timeout to infinite for persistent SSE stream
            socket.soTimeout = 0

            val header = StringBuilder(384)
                .append("HTTP/1.1 200 OK\r\n")
                .append("Content-Type: text/event-stream; charset=utf-8\r\n")
                .append("Cache-Control: no-cache, no-store\r\n")
                .append("Connection: keep-alive\r\n")
                .append("X-Accel-Buffering: no\r\n")
                .append("Mcp-Session-Id: ").append(sessionId).append("\r\n")
                .append("MCP-Protocol-Version: ").append(protocolVersion).append("\r\n")
                .append("Access-Control-Allow-Origin: *\r\n")
                .append("Access-Control-Expose-Headers: ").append(CORS_EXPOSE_HEADERS).append("\r\n")
                .append("Vary: Origin\r\n")
                .append("\r\n")
                .toString()
            out.write(header.toByteArray(StandardCharsets.UTF_8))
            out.write(": connected\n\n".toByteArray(StandardCharsets.UTF_8))
            out.flush()

            val pingBytes = ": ping\n\n".toByteArray(StandardCharsets.UTF_8)
            while (running.get() && !socket.isClosed && activeSessions.containsKey(sessionId)) {
                try {
                    Thread.sleep(SSE_PING_INTERVAL_MS)
                    if (!running.get() || socket.isClosed || !activeSessions.containsKey(sessionId)) break
                    out.write(pingBytes)
                    out.flush()
                } catch (_: InterruptedException) {
                    break
                } catch (_: Exception) {
                    break
                }
            }
        } finally {
            releaseSseSlot(sessionId, socket)
        }
    }

    private fun handleMcpDelete(
        req: HttpRequest,
        remoteIp: String,
        out: OutputStream,
        keepAlive: Boolean,
    ) {
        authenticate(req, remoteIp, out, keepAlive) ?: return
        val sessionId = sanitizeSessionId(req.headers["mcp-session-id"])
        val headers = LinkedHashMap<String, String>()
        headers["MCP-Protocol-Version"] = negotiateProtocolVersion(req.headers["mcp-protocol-version"])
        if (sessionId != null) {
            activeSessions.remove(sessionId)
            closeSessionSseStreams(sessionId)
            headers["Mcp-Session-Id"] = sessionId
        }
        writeResponse(
            out = out,
            status = 204,
            reason = "No Content",
            contentType = "text/plain",
            body = ByteArray(0),
            extraHeaders = headers,
            keepAlive = keepAlive,
        )
    }

    private fun handleJsonRpcObject(
        rpc: JSONObject,
        principal: AuthPrincipal,
        protocolVersion: String,
    ): JSONObject? {
        val hasId = rpc.has("id") && !rpc.isNull("id")
        val id: Any = if (hasId) rpc.get("id") else JSONObject.NULL
        val method = rpc.optString("method", "")

        if (method.isEmpty()) {
            return if (hasId) jsonRpcError(id, -32600, "Missing method") else null
        }

        // Notifications have no id and expect no response body
        if (!hasId || method.startsWith("notifications/")) {
            return null
        }

        return when (method) {
            "initialize" -> {
                val result = JSONObject()
                    .put("protocolVersion", protocolVersion)
                    .put(
                        "capabilities",
                        JSONObject().put("tools", JSONObject().put("listChanged", false)),
                    )
                    .put(
                        "serverInfo",
                        JSONObject()
                            .put("name", "PocketMCP")
                            .put("version", SERVER_VERSION),
                    )
                    .put("instructions", INITIALIZE_INSTRUCTIONS)
                jsonRpcResult(id, result)
            }
            "ping" -> jsonRpcResult(id, JSONObject())
            "tools/list" -> {
                val cached = getOrBuildToolsListResultJson()
                jsonRpcResult(id, JSONObject(cached))
            }
            "tools/call" -> {
                val params = rpc.optJSONObject("params") ?: JSONObject()
                val toolName = params.optString("name", "")
                val arguments = params.optJSONObject("arguments") ?: JSONObject()
                if (toolName.isBlank()) {
                    return jsonRpcError(id, -32602, "Missing tool name")
                }
                val execResult = toolExecutor.execute(toolName, arguments, principal.actor)
                val (totalCalls, avgLatencyMs) = toolExecutor.getStats()
                onMetrics(totalCalls, avgLatencyMs)
                jsonRpcResult(id, execResult)
            }
            else -> jsonRpcError(id, -32601, "Method not found: $method")
        }
    }

    private fun authenticate(
        req: HttpRequest,
        remoteIp: String,
        out: OutputStream,
        keepAlive: Boolean,
    ): AuthPrincipal? {
        val wwwAuth =
            "Bearer realm=\"pocketmcp\", resource_metadata=\"$normalizedBaseUrl/.well-known/oauth-protected-resource\""

        // Unauthenticated discovery probe: immediately return 401 WITHOUT burning auth rate-limit
        val authHeader = req.headers["authorization"]?.trim().orEmpty()
        if (authHeader.isEmpty()) {
            writeJson(
                out,
                401,
                JSONObject()
                    .put("error", "unauthorized")
                    .put("error_description", "Authorization header required"),
                extraHeaders = mapOf("WWW-Authenticate" to wwwAuth),
                keepAlive = keepAlive,
            )
            return null
        }

        if (securityStore.isIpLocked(remoteIp)) {
            writeJson(
                out,
                429,
                JSONObject().put("error", "too_many_requests").put("error_description", "IP temporarily locked"),
                keepAlive = keepAlive,
            )
            return null
        }

        val token = if (authHeader.startsWith("Bearer ", ignoreCase = true)) {
            authHeader.substring(7).trim()
        } else {
            ""
        }
        val principal = if (token.isNotEmpty()) securityStore.verifyAnyToken(token) else null
        if (principal == null) {
            val locked = securityStore.recordAuthFailure(remoteIp)
            val status = if (locked) 429 else 401
            writeJson(
                out,
                status,
                JSONObject()
                    .put("error", if (locked) "too_many_requests" else "invalid_token")
                    .put("error_description", "Valid Bearer or OAuth token required"),
                extraHeaders = mapOf("WWW-Authenticate" to wwwAuth),
                keepAlive = keepAlive,
            )
            return null
        }
        return principal
    }

    private fun acquireSseSlot(sessionId: String, socket: Socket): Boolean = synchronized(sseHubLock) {
        if (sseGlobalCount.get() >= MAX_GLOBAL_SSE_STREAMS) {
            return@synchronized false
        }
        val sessionSet = sseSessionSockets[sessionId]
        if (sessionSet != null && sessionSet.size >= MAX_SESSION_SSE_STREAMS) {
            return@synchronized false
        }
        val targetSet = sessionSet ?: LinkedHashSet<Socket>().also { sseSessionSockets[sessionId] = it }
        targetSet.add(socket)
        sseGlobalCount.incrementAndGet()
        true
    }

    private fun releaseSseSlot(sessionId: String, socket: Socket) = synchronized(sseHubLock) {
        val sessionSet = sseSessionSockets[sessionId]
        if (sessionSet != null && sessionSet.remove(socket)) {
            sseGlobalCount.decrementAndGet().coerceAtLeast(0)
            if (sessionSet.isEmpty()) {
                sseSessionSockets.remove(sessionId)
            }
        }
    }

    private fun closeSessionSseStreams(sessionId: String) {
        val toClose: List<Socket> = synchronized(sseHubLock) {
            val set = sseSessionSockets.remove(sessionId) ?: return
            val list = set.toList()
            sseGlobalCount.addAndGet(-list.size)
            if (sseGlobalCount.get() < 0) {
                sseGlobalCount.set(0)
            }
            list
        }
        for (sock in toClose) {
            try {
                sock.close()
            } catch (_: Exception) {
            }
        }
    }

    private fun closeAllSseStreams() {
        val toClose: List<Socket> = synchronized(sseHubLock) {
            val all = ArrayList<Socket>()
            for (set in sseSessionSockets.values) {
                all.addAll(set)
            }
            sseSessionSockets.clear()
            sseGlobalCount.set(0)
            all
        }
        for (sock in toClose) {
            try {
                sock.close()
            } catch (_: Exception) {
            }
        }
    }

    private fun getOrBuildToolsListResultJson(): String {
        cachedToolsListResultJson.get()?.let { return it }
        val toolsArr = JSONArray()
        for (schema in toolExecutor.listTools()) {
            toolsArr.put(toJsonValue(schema))
        }
        val built = JSONObject().put("tools", toolsArr).toString()
        cachedToolsListResultJson.compareAndSet(null, built)
        return cachedToolsListResultJson.get() ?: built
    }

    private fun serializeJsonId(id: Any): String = when (id) {
        is Number, is Boolean -> id.toString()
        else -> JSONObject.quote(id.toString())
    }

    private fun negotiateProtocolVersion(requested: String?): String {
        val candidate = requested?.trim().orEmpty()
        return if (candidate in SUPPORTED_PROTOCOL_VERSIONS) candidate else MCP_PROTOCOL_VERSION
    }

    private fun sanitizeSessionId(raw: String?): String? {
        val trimmed = raw?.trim().orEmpty()
        if (trimmed.isEmpty() || trimmed.length > 128) return null
        for (ch in trimmed) {
            if (ch.code < 0x21 || ch.code > 0x7E) return null
        }
        return trimmed
    }

    private fun resolveSessionId(req: HttpRequest): String {
        val sessionId = sanitizeSessionId(req.headers["mcp-session-id"]) ?: UUID.randomUUID().toString()
        activeSessions[sessionId] = System.currentTimeMillis()
        return sessionId
    }

    private fun acceptsEventStream(req: HttpRequest): Boolean {
        val accept = req.headers["accept"] ?: return false
        return accept.contains("text/event-stream", ignoreCase = true)
    }

    private fun writeChunk(out: OutputStream, text: String) {
        val bytes = text.toByteArray(StandardCharsets.UTF_8)
        if (bytes.isEmpty()) return
        val sizeLine = "${bytes.size.toString(16)}\r\n".toByteArray(StandardCharsets.US_ASCII)
        out.write(sizeLine)
        out.write(bytes)
        out.write(CRLF_BYTES)
        out.flush()
    }

    private fun readHttpRequest(input: InputStream): HttpRequest? {
        val requestLine = readLineCrlf(input) ?: return null
        if (requestLine.isBlank()) return null

        val parts = requestLine.split(" ")
        if (parts.size < 2) return null
        val method = parts[0].trim().uppercase()
        val rawTarget = parts[1].trim()
        val httpVersion = if (parts.size >= 3) parts[2].trim() else "HTTP/1.1"

        val qIdx = rawTarget.indexOf('?')
        val path = if (qIdx >= 0) rawTarget.substring(0, qIdx) else rawTarget
        val queryStr = if (qIdx >= 0) rawTarget.substring(qIdx + 1) else ""
        val query = parseQueryString(queryStr)

        val headers = LinkedHashMap<String, String>()
        var headerCount = 0
        while (headerCount < MAX_HEADERS) {
            val line = readLineCrlf(input) ?: break
            if (line.isEmpty()) break
            headerCount++
            val colon = line.indexOf(':')
            if (colon > 0) {
                val key = line.substring(0, colon).trim().lowercase()
                val value = line.substring(colon + 1).trim()
                val existing = headers[key]
                headers[key] = if (existing == null) value else "$existing, $value"
            }
        }

        val transferEncoding = headers["transfer-encoding"]?.lowercase().orEmpty()
        val body = when {
            transferEncoding.contains("chunked") -> readChunkedBody(input)
            headers.containsKey("content-length") -> {
                val len = headers["content-length"]?.toIntOrNull()?.coerceIn(0, MAX_BODY_BYTES) ?: 0
                readFixedBody(input, len)
            }
            else -> ByteArray(0)
        }

        return HttpRequest(
            method = method,
            path = path,
            httpVersion = httpVersion,
            query = query,
            headers = headers,
            body = body,
        )
    }

    private fun readLineCrlf(input: InputStream): String? {
        val baos = ByteArrayOutputStream(128)
        var prev = -1
        var count = 0
        while (count < MAX_HEADER_LINE_BYTES) {
            val b = input.read()
            if (b == -1) {
                return if (baos.size() == 0) null else baos.toString(StandardCharsets.UTF_8.name())
            }
            if (b == '\n'.code) {
                val bytes = baos.toByteArray()
                val len = if (prev == '\r'.code && bytes.isNotEmpty()) bytes.size - 1 else bytes.size
                return String(bytes, 0, len, StandardCharsets.UTF_8)
            }
            baos.write(b)
            prev = b
            count++
        }
        return baos.toString(StandardCharsets.UTF_8.name())
    }

    private fun readFixedBody(input: InputStream, length: Int): ByteArray {
        if (length <= 0) return ByteArray(0)
        val buffer = ByteArray(length)
        var offset = 0
        while (offset < length) {
            val read = input.read(buffer, offset, length - offset)
            if (read == -1) throw EOFException("Unexpected EOF while reading body")
            offset += read
        }
        return buffer
    }

    private fun readChunkedBody(input: InputStream): ByteArray {
        val baos = ByteArrayOutputStream()
        while (true) {
            val sizeLine = readLineCrlf(input) ?: throw EOFException("Unexpected EOF in chunked body")
            val semi = sizeLine.indexOf(';')
            val sizeToken = (if (semi >= 0) sizeLine.substring(0, semi) else sizeLine).trim()
            val chunkSize = sizeToken.toIntOrNull(16) ?: throw EOFException("Invalid chunk size: $sizeToken")
            if (chunkSize == 0) {
                // Consume trailing headers until blank line
                while (true) {
                    val trailer = readLineCrlf(input) ?: break
                    if (trailer.isEmpty()) break
                }
                break
            }
            if (baos.size() + chunkSize > MAX_BODY_BYTES) {
                throw IllegalArgumentException("Chunked request body exceeds limit")
            }
            val chunk = readFixedBody(input, chunkSize)
            baos.write(chunk)
            // Consume CRLF after chunk payload
            readLineCrlf(input)
        }
        return baos.toByteArray()
    }

    private fun writeJson(
        out: OutputStream,
        status: Int,
        json: JSONObject,
        extraHeaders: Map<String, String> = emptyMap(),
        keepAlive: Boolean = true,
    ) {
        val bytes = json.toString().toByteArray(StandardCharsets.UTF_8)
        writeResponse(
            out = out,
            status = status,
            reason = reasonPhrase(status),
            contentType = "application/json; charset=utf-8",
            body = bytes,
            extraHeaders = extraHeaders,
            keepAlive = keepAlive,
        )
    }

    private fun writeHtml(out: OutputStream, status: Int, html: String, keepAlive: Boolean) {
        val bytes = html.toByteArray(StandardCharsets.UTF_8)
        // Intentionally omit form-action from CSP: Chromium enforces form-action across
        // 302 redirect chains (oauth-redirect.googleusercontent.com -> gemini.google.com).
        val securityHeaders = mapOf(
            "Content-Security-Policy" to "default-src 'none'; style-src 'unsafe-inline'; base-uri 'self'; frame-ancestors 'none'",
            "X-Content-Type-Options" to "nosniff",
            "Referrer-Policy" to "no-referrer",
            "Cache-Control" to "no-store",
        )
        writeResponse(
            out = out,
            status = status,
            reason = reasonPhrase(status),
            contentType = "text/html; charset=utf-8",
            body = bytes,
            extraHeaders = securityHeaders,
            keepAlive = keepAlive,
        )
    }

    private fun writeResponse(
        out: OutputStream,
        status: Int,
        reason: String,
        contentType: String,
        body: ByteArray,
        extraHeaders: Map<String, String> = emptyMap(),
        keepAlive: Boolean = true,
    ) {
        val sb = StringBuilder(384)
            .append("HTTP/1.1 ").append(status).append(' ').append(reason).append("\r\n")
            .append("Content-Type: ").append(contentType).append("\r\n")
            .append("Content-Length: ").append(body.size).append("\r\n")
            .append("Access-Control-Allow-Origin: *\r\n")
            .append("Access-Control-Allow-Headers: Authorization, Content-Type, Accept, Mcp-Session-Id, MCP-Protocol-Version\r\n")
            .append("Access-Control-Allow-Methods: GET, POST, HEAD, DELETE, OPTIONS\r\n")
            .append("Access-Control-Expose-Headers: ").append(CORS_EXPOSE_HEADERS).append("\r\n")
            .append("Access-Control-Max-Age: 600\r\n")
            .append("Vary: Origin\r\n")
        if (keepAlive) {
            sb.append("Connection: keep-alive\r\n")
            sb.append("Keep-Alive: timeout=").append(KEEP_ALIVE_TIMEOUT_SEC)
                .append(", max=").append(MAX_KEEP_ALIVE_REQUESTS).append("\r\n")
        } else {
            sb.append("Connection: close\r\n")
        }
        for ((k, v) in extraHeaders) {
            sb.append(k).append(": ").append(v).append("\r\n")
        }
        sb.append("\r\n")
        out.write(sb.toString().toByteArray(StandardCharsets.UTF_8))
        if (body.isNotEmpty()) {
            out.write(body)
        }
    }

    private fun extractClientIp(req: HttpRequest, socket: Socket): String {
        val cfIp = req.headers["cf-connecting-ip"]?.trim()
        if (!cfIp.isNullOrEmpty()) return cfIp
        val xff = req.headers["x-forwarded-for"]?.split(",")?.firstOrNull()?.trim()
        if (!xff.isNullOrEmpty()) return xff
        return socket.inetAddress?.hostAddress ?: "127.0.0.1"
    }

    private fun parseQueryString(raw: String): Map<String, String> {
        if (raw.isEmpty()) return emptyMap()
        val map = LinkedHashMap<String, String>()
        for (pair in raw.split("&")) {
            if (pair.isEmpty()) continue
            val eq = pair.indexOf('=')
            val k = if (eq >= 0) urlDecode(pair.substring(0, eq)) else urlDecode(pair)
            val v = if (eq >= 0) urlDecode(pair.substring(eq + 1)) else ""
            map[k] = v
        }
        return map
    }

    private fun parseFormEncoded(body: ByteArray): Map<String, String> =
        parseQueryString(String(body, StandardCharsets.UTF_8))

    private fun parseJsonObject(body: ByteArray): JSONObject? {
        return try {
            JSONObject(String(body, StandardCharsets.UTF_8))
        } catch (_: Exception) {
            null
        }
    }

    private fun jsonRpcResult(id: Any, result: JSONObject): JSONObject =
        JSONObject().put("jsonrpc", "2.0").put("id", id).put("result", result)

    private fun jsonRpcError(id: Any, code: Int, message: String): JSONObject =
        JSONObject()
            .put("jsonrpc", "2.0")
            .put("id", id)
            .put("error", JSONObject().put("code", code).put("message", message))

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

    private fun urlEncode(value: String): String =
        URLEncoder.encode(value, StandardCharsets.UTF_8.name())

    private fun urlDecode(value: String): String =
        URLDecoder.decode(value, StandardCharsets.UTF_8.name())

    private fun escapeHtml(raw: String): String =
        raw.replace("&", "&amp;")
            .replace("<", "&lt;")
            .replace(">", "&gt;")
            .replace("\"", "&quot;")
            .replace("'", "&#39;")

    private fun reasonPhrase(status: Int): String = when (status) {
        200 -> "OK"
        201 -> "Created"
        202 -> "Accepted"
        204 -> "No Content"
        302 -> "Found"
        400 -> "Bad Request"
        401 -> "Unauthorized"
        403 -> "Forbidden"
        404 -> "Not Found"
        429 -> "Too Many Requests"
        503 -> "Service Unavailable"
        else -> "Internal Server Error"
    }

    companion object {
        private const val SERVER_VERSION = "2.1.0"
        private const val MCP_PROTOCOL_VERSION = "2025-11-25"
        private val SUPPORTED_PROTOCOL_VERSIONS = setOf(
            "2025-11-25",
            "2025-06-18",
            "2025-03-26",
            "2024-11-05",
        )
        private const val INITIALIZE_INSTRUCTIONS =
            "PocketMCP Android v2.1.0. Minimize cloud round-trips by preferring batch and composite tools: use fs_batch_read for multi-file reads, fs_search_batch for multi-pattern searches, and phone_device_spec for consolidated device status and hardware specs."
        private const val CORS_EXPOSE_HEADERS = "Mcp-Session-Id, MCP-Protocol-Version, WWW-Authenticate"
        private const val KEEP_ALIVE_TIMEOUT_MS = 120_000
        private const val KEEP_ALIVE_TIMEOUT_SEC = 120
        private const val MAX_KEEP_ALIVE_REQUESTS = 200
        private const val MAX_GLOBAL_SSE_STREAMS = 8
        private const val MAX_SESSION_SSE_STREAMS = 2
        private const val SSE_PING_INTERVAL_MS = 15_000L
        private const val PROGRESS_HEARTBEAT_MS = 3_000L
        private const val IO_BUFFER_SIZE = 16_384
        private const val MAX_HEADERS = 100
        private const val MAX_HEADER_LINE_BYTES = 16_384
        private const val MAX_BODY_BYTES = 8 * 1024 * 1024
        private val CRLF_BYTES = "\r\n".toByteArray(StandardCharsets.US_ASCII)
        private val CHUNK_TERMINATOR = "0\r\n\r\n".toByteArray(StandardCharsets.US_ASCII)
    }
}
