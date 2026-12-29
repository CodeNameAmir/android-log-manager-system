package com.example.myapplication.util

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import java.net.HttpURLConnection
import java.net.URL
import java.net.URLEncoder

data class VerifiedGoogleProfile(
    val sub: String,
    val email: String,
    val displayName: String?
)

sealed interface GoogleTokenVerificationResult {
    data class Verified(val profile: VerifiedGoogleProfile) : GoogleTokenVerificationResult
    data class Failed(val message: String) : GoogleTokenVerificationResult
}

/**
 * Verifies Google OAuth ID tokens via Google's HTTPS `tokeninfo` endpoint.
 * Used for Local mode Google Sign-In on Android and the embedded Web dashboard.
 */
object GoogleIdTokenVerifier {
    private const val TOKENINFO_URL = "https://oauth2.googleapis.com/tokeninfo?id_token="
    private val json = Json { ignoreUnknownKeys = true }

    suspend fun verify(
        idToken: String,
        expectedClientId: String,
        nowEpochSeconds: Long = System.currentTimeMillis() / 1000L
    ): GoogleTokenVerificationResult = withContext(Dispatchers.IO) {
        val cleanToken = idToken.trim()
        val cleanClientId = expectedClientId.trim()
        if (cleanClientId.isBlank()) {
            return@withContext GoogleTokenVerificationResult.Failed(
                "Google Sign-In is not configured (missing GOOGLE_WEB_CLIENT_ID)."
            )
        }
        if (cleanToken.isBlank() || cleanToken.length > 8192) {
            return@withContext GoogleTokenVerificationResult.Failed("Invalid Google ID token.")
        }

        val conn = try {
            val encoded = URLEncoder.encode(cleanToken, "UTF-8")
            (URL(TOKENINFO_URL + encoded).openConnection() as HttpURLConnection).apply {
                requestMethod = "GET"
                connectTimeout = 10_000
                readTimeout = 10_000
            }
        } catch (_: Exception) {
            return@withContext GoogleTokenVerificationResult.Failed("Unable to reach Google verification service.")
        }

        try {
            val status = conn.responseCode
            val body = (if (status in 200..299) conn.inputStream else conn.errorStream)
                ?.bufferedReader(Charsets.UTF_8)
                ?.use { it.readText() }
                .orEmpty()
            if (status !in 200..299) {
                return@withContext GoogleTokenVerificationResult.Failed("Google token verification failed.")
            }
            validateClaimsJson(body, cleanClientId, nowEpochSeconds)
        } catch (_: Exception) {
            GoogleTokenVerificationResult.Failed("Unable to verify Google account right now.")
        } finally {
            conn.disconnect()
        }
    }

    internal fun validateClaimsJson(
        body: String,
        expectedClientId: String,
        nowEpochSeconds: Long
    ): GoogleTokenVerificationResult {
        val obj = try {
            json.parseToJsonElement(body).jsonObject
        } catch (_: Exception) {
            return GoogleTokenVerificationResult.Failed("Malformed response from Google.")
        }
        val iss = obj["iss"]?.jsonPrimitive?.content?.trim().orEmpty()
        val aud = obj["aud"]?.jsonPrimitive?.content?.trim().orEmpty()
        val sub = obj["sub"]?.jsonPrimitive?.content?.trim().orEmpty()
        val email = obj["email"]?.jsonPrimitive?.content?.trim()?.lowercase().orEmpty()
        val emailVerified = obj["email_verified"]?.jsonPrimitive?.content?.equals("true", ignoreCase = true) == true
        val exp = obj["exp"]?.jsonPrimitive?.content?.toLongOrNull() ?: 0L
        val name = obj["name"]?.jsonPrimitive?.content?.trim()?.takeIf { it.isNotBlank() }
            ?: obj["given_name"]?.jsonPrimitive?.content?.trim()?.takeIf { it.isNotBlank() }

        val allowedAudiences = expectedClientId.split(',').map { it.trim() }.filter { it.isNotBlank() }
        val issuerValid = iss == "https://accounts.google.com" || iss == "accounts.google.com"
        val emailValid = email.length in 5..254 && Regex("^[^@\\s]+@[^@\\s]+\\.[^@\\s]+$").matches(email)

        if (!issuerValid || aud !in allowedAudiences || !emailVerified || !emailValid || sub.isBlank() || exp <= nowEpochSeconds) {
            return GoogleTokenVerificationResult.Failed("Google account token could not be verified.")
        }

        return GoogleTokenVerificationResult.Verified(
            VerifiedGoogleProfile(
                sub = sub,
                email = email,
                displayName = name
            )
        )
    }

    fun deriveSafeLocalUsername(email: String, displayName: String?): String {
        val seed = (displayName?.takeIf { it.isNotBlank() } ?: email.substringBefore('@'))
            .lowercase()
            .replace(Regex("[^a-z0-9_.-]+"), "_")
            .trim('_', '.', '-')
            .take(48)
        return if (seed.length < 2 || seed.equals("admin", ignoreCase = true)) {
            "google_user"
        } else {
            seed
        }
    }
}
