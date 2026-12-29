package com.example.myapplication.service

import com.example.myapplication.util.TokenCipher
import com.example.myapplication.util.TokenDecryptResult
import io.ktor.server.sessions.SessionStorage
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import kotlinx.serialization.Serializable
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import java.io.File
import java.security.MessageDigest
import java.util.concurrent.ConcurrentHashMap

/**
 * Encrypted, disk-backed Ktor [SessionStorage] so web dashboard sessions survive
 * server stop/start and app restarts.
 *
 * - Files are named strictly by SHA-256 hex digest of the opaque session ID (never raw IDs).
 * - Session payloads are encrypted at rest via [TokenCipher] (Android Keystore AES-256-GCM on device).
 * - Writes are atomic (temp file + rename) and bounded to [baseDir] using canonical path checks.
 * - Expired entries are rejected on read and lazily pruned on writes.
 */
class PersistentSessionStorage(
    private val baseDir: File,
    private val tokenCipher: TokenCipher,
    private val defaultMaxAgeSeconds: Long = WEB_SESSION_MAX_AGE_SECONDS,
    private val slidingRenewThresholdSeconds: Long = defaultMaxAgeSeconds / 2,
    private val clock: () -> Long = System::currentTimeMillis
) : SessionStorage {

    @Serializable
    private data class StoredEnvelope(
        val data: String,
        val expiresAtMs: Long
    )

    private val json = Json { ignoreUnknownKeys = true }
    private val lock = Any()
    private val memoryCache = ConcurrentHashMap<String, StoredEnvelope>()

    init {
        if (!baseDir.exists()) {
            baseDir.mkdirs()
        }
    }

    private fun hashSessionId(id: String): String {
        val digest = MessageDigest.getInstance("SHA-256").digest(id.toByteArray(Charsets.UTF_8))
        return digest.joinToString("") { "%02x".format(it) }
    }

    private fun resolveSessionFile(id: String): File {
        val fileName = "${hashSessionId(id)}.sess"
        val baseCanonical = baseDir.canonicalFile
        val target = File(baseCanonical, fileName).canonicalFile
        val prefix = baseCanonical.path + File.separator
        if (!target.path.startsWith(prefix)) {
            throw SecurityException("Resolved session path escapes session directory.")
        }
        return target
    }

    private fun writeEnvelopeLocked(id: String, envelope: StoredEnvelope) {
        if (!baseDir.exists()) {
            baseDir.mkdirs()
        }
        val target = resolveSessionFile(id)
        val tmp = File(target.parentFile, "${target.name}.tmp")
        val serialized = json.encodeToString(envelope)
        val encrypted = tokenCipher.encrypt(serialized)
        tmp.writeText(encrypted, Charsets.UTF_8)
        if (!tmp.renameTo(target)) {
            target.writeText(encrypted, Charsets.UTF_8)
            tmp.delete()
        }
        memoryCache[id] = envelope
    }

    private fun readEnvelopeLocked(id: String): StoredEnvelope? {
        val now = clock()
        memoryCache[id]?.let { cached ->
            if (cached.expiresAtMs > now) return cached
            memoryCache.remove(id)
            runCatching { resolveSessionFile(id).delete() }
            return null
        }

        val file = runCatching { resolveSessionFile(id) }.getOrNull() ?: return null
        if (!file.isFile) return null

        val raw = runCatching { file.readText(Charsets.UTF_8) }.getOrNull() ?: return null
        val decrypted = when (val res = tokenCipher.decrypt(raw)) {
            is TokenDecryptResult.Encrypted -> res.plaintext
            is TokenDecryptResult.LegacyPlaintext -> {
                // Refuse unencrypted legacy blobs in persistent session store.
                runCatching { file.delete() }
                return null
            }
            is TokenDecryptResult.Failed -> {
                runCatching { file.delete() }
                return null
            }
        }

        val envelope = runCatching { json.decodeFromString<StoredEnvelope>(decrypted) }.getOrNull()
        if (envelope == null || envelope.expiresAtMs <= now) {
            runCatching { file.delete() }
            return null
        }
        memoryCache[id] = envelope
        return envelope
    }

    private fun pruneExpiredLocked() {
        val now = clock()
        memoryCache.entries.removeIf { it.value.expiresAtMs <= now }
        val files = baseDir.listFiles { f -> f.isFile && f.name.endsWith(".sess") } ?: return
        for (file in files) {
            val raw = runCatching { file.readText(Charsets.UTF_8) }.getOrNull() ?: continue
            val decrypted = (tokenCipher.decrypt(raw) as? TokenDecryptResult.Encrypted)?.plaintext
            if (decrypted == null) {
                runCatching { file.delete() }
                continue
            }
            val envelope = runCatching { json.decodeFromString<StoredEnvelope>(decrypted) }.getOrNull()
            if (envelope == null || envelope.expiresAtMs <= now) {
                runCatching { file.delete() }
            }
        }
    }

    override suspend fun write(id: String, value: String): Unit = withContext(Dispatchers.IO) {
        if (id.isBlank()) return@withContext
        synchronized(lock) {
            val ttlMs = defaultMaxAgeSeconds.coerceAtLeast(60L) * 1000L
            writeEnvelopeLocked(id, StoredEnvelope(data = value, expiresAtMs = clock() + ttlMs))
            runCatching { pruneExpiredLocked() }
        }
    }

    override suspend fun read(id: String): String = withContext(Dispatchers.IO) {
        if (id.isBlank()) throw NoSuchElementException("Blank session ID")
        synchronized(lock) {
            val envelope = readEnvelopeLocked(id)
                ?: throw NoSuchElementException("Session $id not found or expired")
            val now = clock()
            val remainingMs = envelope.expiresAtMs - now
            val thresholdMs = slidingRenewThresholdSeconds.coerceAtLeast(0L) * 1000L
            if (thresholdMs > 0L && remainingMs < thresholdMs) {
                val extended = envelope.copy(expiresAtMs = now + defaultMaxAgeSeconds * 1000L)
                runCatching { writeEnvelopeLocked(id, extended) }
            }
            envelope.data
        }
    }

    override suspend fun invalidate(id: String): Unit = withContext(Dispatchers.IO) {
        if (id.isBlank()) return@withContext
        synchronized(lock) {
            memoryCache.remove(id)
            runCatching { resolveSessionFile(id).delete() }
        }
    }
}
