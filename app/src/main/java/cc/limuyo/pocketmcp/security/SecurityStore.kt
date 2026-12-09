package cc.limuyo.pocketmcp.security

import android.content.Context
import androidx.security.crypto.EncryptedSharedPreferences
import androidx.security.crypto.MasterKey
import cc.limuyo.pocketmcp.model.PairingRequest
import cc.limuyo.pocketmcp.model.PermissionTier
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.net.URI
import java.nio.charset.StandardCharsets
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.Base64
import java.util.concurrent.ConcurrentHashMap

data class AuthPrincipal(
    val actor: String,
    val clientId: String,
    val scope: String,
    val authType: String,
)

data class OAuthClient(
    val clientId: String,
    val clientName: String,
    val redirectUris: List<String>,
    val createdAtMs: Long,
    var lastUsedAtMs: Long,
)

data class ApprovedRedirect(
    val redirectUri: String,
    val code: String,
    val state: String?,
)

data class TokenPair(
    val accessToken: String,
    val refreshToken: String,
    val expiresInSec: Long,
    val scope: String,
)

data class SecurityResult<T>(
    val ok: Boolean,
    val value: T? = null,
    val errorCode: String? = null,
    val errorDescription: String? = null,
    val httpStatus: Int = 200,
) {
    companion object {
        fun <T> success(value: T, httpStatus: Int = 200): SecurityResult<T> =
            SecurityResult(ok = true, value = value, httpStatus = httpStatus)

        fun <T> failure(
            errorCode: String,
            errorDescription: String,
            httpStatus: Int = 400,
        ): SecurityResult<T> = SecurityResult(
            ok = false,
            errorCode = errorCode,
            errorDescription = errorDescription,
            httpStatus = httpStatus,
        )
    }
}

class SecurityStore(
    private val storageDir: File,
    private val secretRead: (String) -> String?,
    private val secretWrite: (String, String) -> Unit,
    private val secretRemove: (String) -> Unit,
    private val clock: () -> Long = { System.currentTimeMillis() },
) {
    private data class PairingTxRecord(
        val txId: String,
        val clientId: String,
        val clientName: String,
        val redirectUri: String,
        val state: String?,
        val codeChallenge: String,
        val scope: String,
        val resource: String?,
        val pairingCodeHash: String,
        val expiresAtMs: Long,
        var used: Boolean = false,
    )

    private data class AuthCodeRecord(
        val codeHash: String,
        val clientId: String,
        val redirectUri: String,
        val codeChallenge: String,
        val scope: String,
        val resource: String?,
        val expiresAtMs: Long,
        var used: Boolean = false,
    )

    private data class AccessTokenRecord(
        val tokenHash: String,
        val tokenHashBytes: ByteArray,
        val clientId: String,
        val scope: String,
        val familyId: String,
        val expiresAtMs: Long,
    )

    private data class RefreshTokenRecord(
        val tokenHash: String,
        val clientId: String,
        val scope: String,
        val familyId: String,
        val expiresAtMs: Long,
        var used: Boolean = false,
        var revoked: Boolean = false,
    )

    private data class RotatedRefreshEntry(
        val tokenPair: TokenPair,
        val clientId: String,
        val familyId: String,
        val rotatedAtMs: Long,
    )

    private data class IpFailureBucket(
        val failedAtMs: MutableList<Long> = mutableListOf(),
        var lockedUntilMs: Long = 0L,
    )

    private val lock = Any()
    private val rng = SecureRandom()
    private val stateFile = File(storageDir, "auth_state.json")

    private val clients = LinkedHashMap<String, OAuthClient>()
    private val pairingTxs = HashMap<String, PairingTxRecord>()
    private val authCodes = HashMap<String, AuthCodeRecord>()
    private val accessTokens = HashMap<String, AccessTokenRecord>()
    private val refreshTokens = HashMap<String, RefreshTokenRecord>()

    // Bounded LRU rate limiters preventing unbounded memory growth from spoofed IPs
    private val ipFailures = object : LinkedHashMap<String, IpFailureBucket>(64, 0.75f, true) {
        override fun removeEldestEntry(eldest: MutableMap.MutableEntry<String, IpFailureBucket>?): Boolean {
            return size > MAX_RATE_LIMIT_ENTRIES
        }
    }
    private val dcrRateLimits = object : LinkedHashMap<String, MutableList<Long>>(64, 0.75f, true) {
        override fun removeEldestEntry(eldest: MutableMap.MutableEntry<String, MutableList<Long>>?): Boolean {
            return size > MAX_RATE_LIMIT_ENTRIES
        }
    }

    // 10s multi-tab OAuth refresh token rotation grace window cache (oldTokenHash -> rotated pair)
    private val refreshRotationGrace = ConcurrentHashMap<String, RotatedRefreshEntry>()

    // Lock-free hot caches for microsecond O(1) zero-disk-IO token verification
    @Volatile
    private var hotBearerHashBytes: ByteArray? = null
    private val hotAccessTokens = ConcurrentHashMap<String, AccessTokenRecord>()

    init {
        if (!storageDir.exists()) {
            storageDir.mkdirs()
        }
        synchronized(lock) {
            loadStateLocked()
            refreshBearerCacheLocked()
            rebuildHotAccessCacheLocked()
        }
    }

    fun saveCloudflareToken(token: String) {
        val clean = token.trim()
        if (clean.isEmpty()) {
            secretRemove(KEY_CLOUDFLARE_TOKEN)
        } else {
            secretWrite(KEY_CLOUDFLARE_TOKEN, clean)
        }
    }

    fun getCloudflareToken(): String? =
        secretRead(KEY_CLOUDFLARE_TOKEN)?.trim()?.takeIf { it.isNotEmpty() }

    fun savePermissionTier(tier: PermissionTier) {
        secretWrite(KEY_PERMISSION_TIER, tier.name)
    }

    fun getPermissionTier(): PermissionTier =
        PermissionTier.fromName(secretRead(KEY_PERMISSION_TIER))

    fun initBearerToken(): String {
        val raw = "pmcp_${randomHex(32)}"
        val hashBytes = sha256Bytes(raw)
        val hashHex = bytesToHex(hashBytes)
        synchronized(lock) {
            secretWrite(KEY_BEARER_HASH, hashHex)
            hotBearerHashBytes = hashBytes
            persistStateLocked()
        }
        return raw
    }

    fun hasActiveBearerToken(): Boolean {
        if (hotBearerHashBytes != null) return true
        return synchronized(lock) {
            refreshBearerCacheLocked()
            hotBearerHashBytes != null
        }
    }

    fun verifyBearerToken(raw: String): Boolean {
        val candidate = raw.trim()
        if (candidate.isEmpty()) return false
        val expectedBytes = hotBearerHashBytes ?: return false
        val actualBytes = sha256Bytes(candidate)
        return MessageDigest.isEqual(expectedBytes, actualBytes)
    }

    fun verifyAnyToken(raw: String): AuthPrincipal? {
        val candidate = raw.trim()
        if (candidate.isEmpty()) return null
        val candidateBytes = sha256Bytes(candidate)

        // Fast-path 1: Lock-free Bearer token verification (O(1) memory, constant-time)
        val bearerExpected = hotBearerHashBytes
        if (bearerExpected != null && MessageDigest.isEqual(bearerExpected, candidateBytes)) {
            return AuthPrincipal(
                actor = "bearer_owner",
                clientId = "local_bearer",
                scope = "mcp:tools",
                authType = "bearer",
            )
        }

        // Fast-path 2: Lock-free OAuth access token verification (O(1) ConcurrentHashMap, constant-time)
        val candidateHex = bytesToHex(candidateBytes)
        val rec = hotAccessTokens[candidateHex] ?: return null
        if (!MessageDigest.isEqual(rec.tokenHashBytes, candidateBytes)) {
            return null
        }
        val now = clock()
        if (now > rec.expiresAtMs) {
            hotAccessTokens.remove(candidateHex, rec)
            return null
        }
        return AuthPrincipal(
            actor = "oauth:${rec.clientId}",
            clientId = rec.clientId,
            scope = rec.scope,
            authType = "oauth",
        )
    }

    fun revokeAllTokens() {
        synchronized(lock) {
            secretRemove(KEY_BEARER_HASH)
            hotBearerHashBytes = null
            hotAccessTokens.clear()
            refreshRotationGrace.clear()
            accessTokens.clear()
            refreshTokens.clear()
            authCodes.clear()
            pairingTxs.clear()
            persistStateLocked()
        }
    }

    fun isIpLocked(ip: String): Boolean = synchronized(lock) {
        val key = normalizeIp(ip)
        val now = clock()
        val bucket = ipFailures[key] ?: return@synchronized false
        if (bucket.lockedUntilMs > now) {
            return@synchronized true
        }
        if (bucket.lockedUntilMs != 0L && bucket.lockedUntilMs <= now) {
            bucket.lockedUntilMs = 0L
            bucket.failedAtMs.clear()
        }
        false
    }

    fun recordAuthFailure(ip: String): Boolean = synchronized(lock) {
        val key = normalizeIp(ip)
        val now = clock()
        val bucket = ipFailures.getOrPut(key) { IpFailureBucket() }
        bucket.failedAtMs.removeAll { now - it > IP_LOCKOUT_WINDOW_MS }
        bucket.failedAtMs.add(now)
        if (bucket.failedAtMs.size >= IP_LOCKOUT_MAX_FAILURES) {
            bucket.lockedUntilMs = now + IP_LOCKOUT_DURATION_MS
            bucket.failedAtMs.clear()
            return@synchronized true
        }
        false
    }

    fun registerClient(
        clientName: String?,
        redirectUris: List<String>,
        remoteIp: String,
    ): SecurityResult<OAuthClient> = synchronized(lock) {
        val now = clock()
        val ipKey = normalizeIp(remoteIp)
        val stamps = dcrRateLimits.getOrPut(ipKey) { mutableListOf() }
        stamps.removeAll { now - it > DCR_WINDOW_MS }
        if (stamps.size >= DCR_MAX_PER_MIN) {
            return@synchronized SecurityResult.failure(
                errorCode = "rate_limit_exceeded",
                errorDescription = "Too many client registrations from this IP",
                httpStatus = 429,
            )
        }

        val cleanedUris = redirectUris.map { it.trim() }.filter { it.isNotEmpty() }.distinct()
        if (cleanedUris.isEmpty() || cleanedUris.size > 10) {
            return@synchronized SecurityResult.failure(
                errorCode = "invalid_client_metadata",
                errorDescription = "redirect_uris must contain 1 to 10 valid URIs",
                httpStatus = 400,
            )
        }
        for (uri in cleanedUris) {
            if (!isAllowedRedirectUri(uri)) {
                return@synchronized SecurityResult.failure(
                    errorCode = "invalid_redirect_uri",
                    errorDescription = "Redirect URI is not permitted: $uri",
                    httpStatus = 400,
                )
            }
        }

        stamps.add(now)

        // LRU eviction capped at 32 clients
        while (clients.size >= DCR_MAX_CLIENTS) {
            val lruKey = clients.entries.minByOrNull { it.value.lastUsedAtMs }?.key ?: break
            clients.remove(lruKey)
        }

        val safeName = clientName?.trim()?.take(64)?.ifEmpty { "MCP Client" } ?: "MCP Client"
        val client = OAuthClient(
            clientId = "pmcp_cli_${randomHex(12)}",
            clientName = safeName,
            redirectUris = cleanedUris,
            createdAtMs = now,
            lastUsedAtMs = now,
        )
        clients[client.clientId] = client
        persistStateLocked()
        SecurityResult.success(client, httpStatus = 201)
    }

    fun getClient(clientId: String): OAuthClient? = synchronized(lock) {
        val client = clients[clientId] ?: return@synchronized null
        client.lastUsedAtMs = clock()
        client
    }

    fun createPairingTransaction(
        clientId: String,
        redirectUri: String,
        state: String?,
        codeChallenge: String,
        codeChallengeMethod: String,
        scope: String?,
        resource: String?,
    ): SecurityResult<PairingRequest> = synchronized(lock) {
        val now = clock()
        pruneExpiredLocked(now)

        val client = clients[clientId]
            ?: return@synchronized SecurityResult.failure(
                errorCode = "unauthorized_client",
                errorDescription = "Unknown client_id",
                httpStatus = 400,
            )
        if (!client.redirectUris.contains(redirectUri)) {
            return@synchronized SecurityResult.failure(
                errorCode = "invalid_request",
                errorDescription = "redirect_uri mismatch",
                httpStatus = 400,
            )
        }
        if (!codeChallengeMethod.equals("S256", ignoreCase = false)) {
            return@synchronized SecurityResult.failure(
                errorCode = "invalid_request",
                errorDescription = "Only PKCE code_challenge_method=S256 is supported",
                httpStatus = 400,
            )
        }
        if (codeChallenge.length !in 43..128) {
            return@synchronized SecurityResult.failure(
                errorCode = "invalid_request",
                errorDescription = "Invalid PKCE code_challenge length",
                httpStatus = 400,
            )
        }

        client.lastUsedAtMs = now
        val txId = "tx_${randomHex(16)}"
        val pairingCode = generatePairingCode()
        val expiresAt = now + PAIRING_TTL_MS
        val normalizedScope = scope?.trim()?.takeIf { it.isNotEmpty() } ?: "mcp:tools"

        val tx = PairingTxRecord(
            txId = txId,
            clientId = clientId,
            clientName = client.clientName,
            redirectUri = redirectUri,
            state = state,
            codeChallenge = codeChallenge,
            scope = normalizedScope,
            resource = resource?.trim()?.takeIf { it.isNotEmpty() },
            pairingCodeHash = sha256Hex(pairingCode),
            expiresAtMs = expiresAt,
            used = false,
        )
        pairingTxs[txId] = tx
        persistStateLocked()

        SecurityResult.success(
            PairingRequest(
                txId = txId,
                code = pairingCode,
                clientName = client.clientName,
                expiresAtMs = expiresAt,
            ),
        )
    }

    fun approvePairing(
        txId: String,
        submittedCode: String,
        remoteIp: String,
    ): SecurityResult<ApprovedRedirect> = synchronized(lock) {
        val now = clock()
        pruneExpiredLocked(now)

        if (isIpLocked(remoteIp)) {
            return@synchronized SecurityResult.failure(
                errorCode = "temporarily_unavailable",
                errorDescription = "Too many failed pairing attempts; IP temporarily locked",
                httpStatus = 429,
            )
        }

        val tx = pairingTxs[txId]
            ?: return@synchronized SecurityResult.failure(
                errorCode = "invalid_request",
                errorDescription = "Pairing transaction not found or expired",
                httpStatus = 400,
            )
        if (tx.used || now > tx.expiresAtMs) {
            pairingTxs.remove(txId)
            persistStateLocked()
            return@synchronized SecurityResult.failure(
                errorCode = "invalid_request",
                errorDescription = "Pairing transaction already used or expired",
                httpStatus = 400,
            )
        }

        val normalizedInput = submittedCode.trim().uppercase().replace("-", "").replace(" ", "")
        val expectedBytes = hexToBytes(tx.pairingCodeHash)
        val actualBytes = sha256Bytes(normalizedInput)
        if (expectedBytes == null || !MessageDigest.isEqual(expectedBytes, actualBytes)) {
            val locked = recordAuthFailure(remoteIp)
            val status = if (locked) 429 else 403
            return@synchronized SecurityResult.failure(
                errorCode = "access_denied",
                errorDescription = if (locked) "Pairing code incorrect; IP locked for 15 minutes" else "Pairing code incorrect",
                httpStatus = status,
            )
        }

        tx.used = true
        pairingTxs.remove(txId)

        val authCode = "pmcp_ac_${randomHex(24)}"
        val codeHash = sha256Hex(authCode)
        authCodes[codeHash] = AuthCodeRecord(
            codeHash = codeHash,
            clientId = tx.clientId,
            redirectUri = tx.redirectUri,
            codeChallenge = tx.codeChallenge,
            scope = tx.scope,
            resource = tx.resource,
            expiresAtMs = now + AUTH_CODE_TTL_MS,
            used = false,
        )
        persistStateLocked()

        SecurityResult.success(
            ApprovedRedirect(
                redirectUri = tx.redirectUri,
                code = authCode,
                state = tx.state,
            ),
        )
    }

    fun exchangeAuthCode(
        code: String,
        redirectUri: String,
        clientId: String,
        codeVerifier: String,
        resource: String?,
    ): SecurityResult<TokenPair> = synchronized(lock) {
        val now = clock()
        pruneExpiredLocked(now)

        val codeHash = sha256Hex(code.trim())
        val rec = authCodes[codeHash]
            ?: return@synchronized SecurityResult.failure(
                errorCode = "invalid_grant",
                errorDescription = "Authorization code not found or expired",
                httpStatus = 400,
            )

        if (rec.used || now > rec.expiresAtMs) {
            authCodes.remove(codeHash)
            persistStateLocked()
            return@synchronized SecurityResult.failure(
                errorCode = "invalid_grant",
                errorDescription = "Authorization code already used or expired",
                httpStatus = 400,
            )
        }
        if (rec.clientId != clientId || rec.redirectUri != redirectUri) {
            return@synchronized SecurityResult.failure(
                errorCode = "invalid_grant",
                errorDescription = "client_id or redirect_uri mismatch",
                httpStatus = 400,
            )
        }
        if (rec.resource != null && resource != null && rec.resource != resource.trim()) {
            return@synchronized SecurityResult.failure(
                errorCode = "invalid_target",
                errorDescription = "resource parameter mismatch",
                httpStatus = 400,
            )
        }
        if (codeVerifier.length !in 43..128) {
            return@synchronized SecurityResult.failure(
                errorCode = "invalid_grant",
                errorDescription = "Invalid PKCE code_verifier",
                httpStatus = 400,
            )
        }

        val computedChallenge = computePkceS256(codeVerifier)
        val expectedChallengeBytes = rec.codeChallenge.toByteArray(StandardCharsets.UTF_8)
        val actualChallengeBytes = computedChallenge.toByteArray(StandardCharsets.UTF_8)
        if (!MessageDigest.isEqual(expectedChallengeBytes, actualChallengeBytes)) {
            return@synchronized SecurityResult.failure(
                errorCode = "invalid_grant",
                errorDescription = "PKCE S256 verification failed",
                httpStatus = 400,
            )
        }

        rec.used = true
        authCodes.remove(codeHash)

        val familyId = "fam_${randomHex(12)}"
        val pair = issueTokenPairLocked(
            clientId = rec.clientId,
            scope = rec.scope,
            familyId = familyId,
            now = now,
        )
        persistStateLocked()
        SecurityResult.success(pair)
    }

    fun refreshAccessToken(
        refreshToken: String,
        clientId: String?,
    ): SecurityResult<TokenPair> = synchronized(lock) {
        val now = clock()
        pruneExpiredLocked(now)

        val tokenHash = sha256Hex(refreshToken.trim())
        val rec = refreshTokens[tokenHash]
            ?: return@synchronized SecurityResult.failure(
                errorCode = "invalid_grant",
                errorDescription = "Refresh token not found",
                httpStatus = 400,
            )

        if (!clientId.isNullOrBlank() && rec.clientId != clientId) {
            return@synchronized SecurityResult.failure(
                errorCode = "invalid_grant",
                errorDescription = "client_id mismatch",
                httpStatus = 400,
            )
        }

        if (rec.revoked) {
            revokeFamilyLocked(rec.familyId)
            persistStateLocked()
            return@synchronized SecurityResult.failure(
                errorCode = "invalid_grant",
                errorDescription = "Refresh token replay detected; entire token family revoked",
                httpStatus = 400,
            )
        }

        // 10s multi-tab grace window: return the same rotated pair if within grace window;
        // after 10s, replay of a rotated token revokes the entire token family.
        if (rec.used) {
            val graceEntry = refreshRotationGrace[tokenHash]
            if (graceEntry != null && (now - graceEntry.rotatedAtMs) in 0L..OAUTH_REFRESH_GRACE_MS) {
                return@synchronized SecurityResult.success(graceEntry.tokenPair)
            }
            refreshRotationGrace.remove(tokenHash)
            revokeFamilyLocked(rec.familyId)
            persistStateLocked()
            return@synchronized SecurityResult.failure(
                errorCode = "invalid_grant",
                errorDescription = "Refresh token replay detected; entire token family revoked",
                httpStatus = 400,
            )
        }

        if (now > rec.expiresAtMs) {
            refreshTokens.remove(tokenHash)
            persistStateLocked()
            return@synchronized SecurityResult.failure(
                errorCode = "invalid_grant",
                errorDescription = "Refresh token expired",
                httpStatus = 400,
            )
        }

        rec.used = true
        val pair = issueTokenPairLocked(
            clientId = rec.clientId,
            scope = rec.scope,
            familyId = rec.familyId,
            now = now,
        )
        refreshRotationGrace[tokenHash] = RotatedRefreshEntry(
            tokenPair = pair,
            clientId = rec.clientId,
            familyId = rec.familyId,
            rotatedAtMs = now,
        )
        persistStateLocked()
        SecurityResult.success(pair)
    }

    private fun issueTokenPairLocked(
        clientId: String,
        scope: String,
        familyId: String,
        now: Long,
    ): TokenPair {
        val accessRaw = "pmcp_at_${randomHex(32)}"
        val refreshRaw = "pmcp_rt_${randomHex(32)}"
        val accessBytes = sha256Bytes(accessRaw)
        val accessHash = bytesToHex(accessBytes)
        val refreshHash = sha256Hex(refreshRaw)

        val accessRec = AccessTokenRecord(
            tokenHash = accessHash,
            tokenHashBytes = accessBytes,
            clientId = clientId,
            scope = scope,
            familyId = familyId,
            expiresAtMs = now + ACCESS_TOKEN_TTL_MS,
        )
        accessTokens[accessHash] = accessRec
        hotAccessTokens[accessHash] = accessRec

        refreshTokens[refreshHash] = RefreshTokenRecord(
            tokenHash = refreshHash,
            clientId = clientId,
            scope = scope,
            familyId = familyId,
            expiresAtMs = now + REFRESH_TOKEN_TTL_MS,
            used = false,
            revoked = false,
        )

        return TokenPair(
            accessToken = accessRaw,
            refreshToken = refreshRaw,
            expiresInSec = ACCESS_TOKEN_TTL_MS / 1000L,
            scope = scope,
        )
    }

    private fun revokeFamilyLocked(familyId: String) {
        val removedAccess = accessTokens.entries.filter { it.value.familyId == familyId }.map { it.key }
        for (hash in removedAccess) {
            accessTokens.remove(hash)
            hotAccessTokens.remove(hash)
        }
        refreshTokens.values.filter { it.familyId == familyId }.forEach {
            it.revoked = true
        }
        refreshRotationGrace.entries.removeAll { it.value.familyId == familyId }
    }

    private fun pruneExpiredLocked(now: Long) {
        pairingTxs.entries.removeAll { it.value.used || now > it.value.expiresAtMs }
        authCodes.entries.removeAll { it.value.used || now > it.value.expiresAtMs }
        val expiredAccess = accessTokens.entries.filter { now > it.value.expiresAtMs }.map { it.key }
        for (hash in expiredAccess) {
            accessTokens.remove(hash)
            hotAccessTokens.remove(hash)
        }
        refreshTokens.entries.removeAll { !it.value.used && !it.value.revoked && now > it.value.expiresAtMs }
        refreshRotationGrace.entries.removeAll { (now - it.value.rotatedAtMs) > OAUTH_REFRESH_GRACE_MS }
    }

    private fun refreshBearerCacheLocked() {
        val storedHex = secretRead(KEY_BEARER_HASH)?.trim()
        hotBearerHashBytes = if (storedHex.isNullOrEmpty()) null else hexToBytes(storedHex)
    }

    private fun rebuildHotAccessCacheLocked() {
        hotAccessTokens.clear()
        val now = clock()
        for ((k, v) in accessTokens) {
            if (now <= v.expiresAtMs) {
                hotAccessTokens[k] = v
            }
        }
    }

    private fun isAllowedRedirectUri(uriStr: String): Boolean {
        return try {
            val uri = URI(uriStr)
            val scheme = uri.scheme?.lowercase() ?: return false
            val host = uri.host?.lowercase() ?: ""
            when (scheme) {
                "https" -> host.isNotEmpty()
                "http" -> host == "127.0.0.1" || host == "localhost" || host == "[::1]"
                else -> scheme.matches(Regex("^[a-z][a-z0-9+.-]{1,31}$")) &&
                    scheme != "javascript" && scheme != "data" && scheme != "file"
            }
        } catch (_: Exception) {
            false
        }
    }

    private fun generatePairingCode(): String {
        val sb = StringBuilder(PAIRING_CODE_LENGTH)
        repeat(PAIRING_CODE_LENGTH) {
            sb.append(PAIRING_ALPHABET[rng.nextInt(PAIRING_ALPHABET.length)])
        }
        return sb.toString()
    }

    private fun randomHex(byteCount: Int): String {
        val bytes = ByteArray(byteCount)
        rng.nextBytes(bytes)
        return bytesToHex(bytes)
    }

    private fun normalizeIp(ip: String): String = ip.trim().ifEmpty { "127.0.0.1" }

    private fun loadStateLocked() {
        if (!stateFile.exists()) return
        try {
            val raw = stateFile.readText(StandardCharsets.UTF_8)
            if (raw.isBlank()) return
            val root = JSONObject(raw)

            val clientsArr = root.optJSONArray("clients") ?: JSONArray()
            for (i in 0 until clientsArr.length()) {
                val obj = clientsArr.optJSONObject(i) ?: continue
                val urisArr = obj.optJSONArray("redirectUris") ?: JSONArray()
                val uris = mutableListOf<String>()
                for (j in 0 until urisArr.length()) {
                    urisArr.optString(j).takeIf { it.isNotEmpty() }?.let { uris.add(it) }
                }
                val client = OAuthClient(
                    clientId = obj.getString("clientId"),
                    clientName = obj.optString("clientName", "MCP Client"),
                    redirectUris = uris,
                    createdAtMs = obj.optLong("createdAtMs", 0L),
                    lastUsedAtMs = obj.optLong("lastUsedAtMs", 0L),
                )
                clients[client.clientId] = client
            }

            val accessArr = root.optJSONArray("accessTokens") ?: JSONArray()
            for (i in 0 until accessArr.length()) {
                val obj = accessArr.optJSONObject(i) ?: continue
                val hash = obj.getString("tokenHash")
                val hashBytes = hexToBytes(hash) ?: continue
                accessTokens[hash] = AccessTokenRecord(
                    tokenHash = hash,
                    tokenHashBytes = hashBytes,
                    clientId = obj.getString("clientId"),
                    scope = obj.optString("scope", "mcp:tools"),
                    familyId = obj.getString("familyId"),
                    expiresAtMs = obj.getLong("expiresAtMs"),
                )
            }

            val refreshArr = root.optJSONArray("refreshTokens") ?: JSONArray()
            for (i in 0 until refreshArr.length()) {
                val obj = refreshArr.optJSONObject(i) ?: continue
                val hash = obj.getString("tokenHash")
                refreshTokens[hash] = RefreshTokenRecord(
                    tokenHash = hash,
                    clientId = obj.getString("clientId"),
                    scope = obj.optString("scope", "mcp:tools"),
                    familyId = obj.getString("familyId"),
                    expiresAtMs = obj.getLong("expiresAtMs"),
                    used = obj.optBoolean("used", false),
                    revoked = obj.optBoolean("revoked", false),
                )
            }
        } catch (_: Exception) {
            // Corrupted state file starts clean without crashing
        }
    }

    private fun persistStateLocked() {
        try {
            if (!storageDir.exists()) {
                storageDir.mkdirs()
            }
            val root = JSONObject()

            val clientsArr = JSONArray()
            for (client in clients.values) {
                clientsArr.put(
                    JSONObject().apply {
                        put("clientId", client.clientId)
                        put("clientName", client.clientName)
                        put("redirectUris", JSONArray(client.redirectUris))
                        put("createdAtMs", client.createdAtMs)
                        put("lastUsedAtMs", client.lastUsedAtMs)
                    },
                )
            }
            root.put("clients", clientsArr)

            val accessArr = JSONArray()
            for (rec in accessTokens.values) {
                accessArr.put(
                    JSONObject().apply {
                        put("tokenHash", rec.tokenHash)
                        put("clientId", rec.clientId)
                        put("scope", rec.scope)
                        put("familyId", rec.familyId)
                        put("expiresAtMs", rec.expiresAtMs)
                    },
                )
            }
            root.put("accessTokens", accessArr)

            val refreshArr = JSONArray()
            for (rec in refreshTokens.values) {
                refreshArr.put(
                    JSONObject().apply {
                        put("tokenHash", rec.tokenHash)
                        put("clientId", rec.clientId)
                        put("scope", rec.scope)
                        put("familyId", rec.familyId)
                        put("expiresAtMs", rec.expiresAtMs)
                        put("used", rec.used)
                        put("revoked", rec.revoked)
                    },
                )
            }
            root.put("refreshTokens", refreshArr)

            val tmpFile = File(storageDir, "auth_state.json.tmp")
            tmpFile.writeText(root.toString(), StandardCharsets.UTF_8)
            if (!tmpFile.renameTo(stateFile)) {
                stateFile.writeText(root.toString(), StandardCharsets.UTF_8)
                tmpFile.delete()
            }
        } catch (_: Exception) {
            // Best-effort atomic persistence
        }
    }

    companion object {
        private const val PREFS_NAME = "pocketmcp_encrypted_prefs"
        private const val KEY_CLOUDFLARE_TOKEN = "cf_tunnel_token"
        private const val KEY_BEARER_HASH = "bearer_token_sha256"
        private const val KEY_PERMISSION_TIER = "permission_tier"

        private const val PAIRING_ALPHABET = "23456789ABCDEFGHJKLMNPQRSTUVWXYZ"
        private const val PAIRING_CODE_LENGTH = 8

        private const val DCR_MAX_CLIENTS = 32
        private const val DCR_MAX_PER_MIN = 5
        private const val DCR_WINDOW_MS = 60_000L

        private const val MAX_RATE_LIMIT_ENTRIES = 1024
        private const val IP_LOCKOUT_MAX_FAILURES = 5
        private const val IP_LOCKOUT_WINDOW_MS = 15 * 60_000L
        private const val IP_LOCKOUT_DURATION_MS = 15 * 60_000L

        private const val OAUTH_REFRESH_GRACE_MS = 10_000L

        private const val PAIRING_TTL_MS = 5 * 60_000L
        private const val AUTH_CODE_TTL_MS = 2 * 60_000L
        private const val ACCESS_TOKEN_TTL_MS = 60 * 60_000L
        private const val REFRESH_TOKEN_TTL_MS = 30L * 24 * 60 * 60_000L

        private val instances = ConcurrentHashMap<String, SecurityStore>()

        fun getOrCreate(
            storageDir: File,
            secretRead: (String) -> String?,
            secretWrite: (String, String) -> Unit,
            secretRemove: (String) -> Unit,
            clock: () -> Long = { System.currentTimeMillis() },
        ): SecurityStore {
            if (!storageDir.exists()) {
                storageDir.mkdirs()
            }
            val key = storageDir.canonicalPath
            return instances.computeIfAbsent(key) {
                SecurityStore(
                    storageDir = storageDir,
                    secretRead = secretRead,
                    secretWrite = secretWrite,
                    secretRemove = secretRemove,
                    clock = clock,
                )
            }
        }

        fun clearInstanceCache() {
            instances.clear()
        }

        fun create(context: Context): SecurityStore {
            val appCtx = context.applicationContext
            val storageDir = File(appCtx.filesDir, "pocketmcp_security").apply { mkdirs() }
            val key = storageDir.canonicalPath
            return instances.computeIfAbsent(key) {
                val prefs = try {
                    val masterKey = MasterKey.Builder(appCtx)
                        .setKeyScheme(MasterKey.KeyScheme.AES256_GCM)
                        .build()
                    EncryptedSharedPreferences.create(
                        appCtx,
                        PREFS_NAME,
                        masterKey,
                        EncryptedSharedPreferences.PrefKeyEncryptionScheme.AES256_SIV,
                        EncryptedSharedPreferences.PrefValueEncryptionScheme.AES256_GCM,
                    )
                } catch (_: Exception) {
                    appCtx.getSharedPreferences(PREFS_NAME + "_fallback", Context.MODE_PRIVATE)
                }
                SecurityStore(
                    storageDir = storageDir,
                    secretRead = { k -> prefs.getString(k, null) },
                    secretWrite = { k, v -> prefs.edit().putString(k, v).apply() },
                    secretRemove = { k -> prefs.edit().remove(k).apply() },
                )
            }
        }

        fun computePkceS256(codeVerifier: String): String {
            val digest = sha256Bytes(codeVerifier)
            return Base64.getUrlEncoder().withoutPadding().encodeToString(digest)
        }

        fun sha256Bytes(input: String): ByteArray =
            MessageDigest.getInstance("SHA-256").digest(input.toByteArray(StandardCharsets.UTF_8))

        fun sha256Hex(input: String): String = bytesToHex(sha256Bytes(input))

        private fun bytesToHex(bytes: ByteArray): String {
            val chars = CharArray(bytes.size * 2)
            val hex = "0123456789abcdef"
            for (i in bytes.indices) {
                val v = bytes[i].toInt() and 0xFF
                chars[i * 2] = hex[v ushr 4]
                chars[i * 2 + 1] = hex[v and 0x0F]
            }
            return String(chars)
        }

        private fun hexToBytes(hex: String): ByteArray? {
            if (hex.length % 2 != 0) return null
            val out = ByteArray(hex.length / 2)
            for (i in out.indices) {
                val hi = Character.digit(hex[i * 2], 16)
                val lo = Character.digit(hex[i * 2 + 1], 16)
                if (hi < 0 || lo < 0) return null
                out[i] = ((hi shl 4) or lo).toByte()
            }
            return out
        }
    }
}
