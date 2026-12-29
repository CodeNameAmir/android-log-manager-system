package com.example.myapplication.service

import com.example.myapplication.util.GoogleIdTokenVerifier
import com.example.myapplication.util.GoogleTokenVerificationResult
import com.example.myapplication.util.TokenCipher
import com.example.myapplication.util.TokenDecryptResult
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.nio.file.Files

class PersistentSessionAndGoogleAuthTest {

    private val fakeCipher = object : TokenCipher {
        override fun encrypt(plaintext: String): String = "enc_test:${plaintext.reversed()}"
        override fun decrypt(stored: String): TokenDecryptResult {
            return if (stored.startsWith("enc_test:")) {
                TokenDecryptResult.Encrypted(stored.removePrefix("enc_test:").reversed())
            } else {
                TokenDecryptResult.LegacyPlaintext(stored)
            }
        }
    }

    @Test
    fun persistentSessionSurvivesNewStorageInstanceAndExpires() = runBlocking {
        val dir = Files.createTempDirectory("lb_sess_test").toFile()
        try {
            var nowMs = 1_000_000L
            val first = PersistentSessionStorage(
                baseDir = dir,
                tokenCipher = fakeCipher,
                defaultMaxAgeSeconds = 100L,
                slidingRenewThresholdSeconds = 50L,
                clock = { nowMs }
            )
            first.write("raw-session-id-123", """{"userId":"u1"}""")

            // Filename must not leak raw session ID.
            val storedFiles = dir.listFiles().orEmpty()
            assertEquals(1, storedFiles.size)
            assertFalse(storedFiles[0].name.contains("raw-session-id-123"))

            // New instance (simulates server/app restart) reads session and renews near expiry.
            nowMs += 60_000L
            val restarted = PersistentSessionStorage(
                baseDir = dir,
                tokenCipher = fakeCipher,
                defaultMaxAgeSeconds = 100L,
                slidingRenewThresholdSeconds = 50L,
                clock = { nowMs }
            )
            assertEquals("""{"userId":"u1"}""", restarted.read("raw-session-id-123"))

            // Because sliding renewal extended expiry by 100s from +60s, +140s is still valid.
            nowMs += 80_000L
            assertEquals("""{"userId":"u1"}""", restarted.read("raw-session-id-123"))

            // After full expiry without access, read fails.
            nowMs += 200_000L
            var expired = false
            try {
                restarted.read("raw-session-id-123")
            } catch (_: NoSuchElementException) {
                expired = true
            }
            assertTrue(expired)
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun persistentSessionRejectsPlaintextTamperedFiles() = runBlocking {
        val dir = Files.createTempDirectory("lb_sess_tamper").toFile()
        try {
            val storage = PersistentSessionStorage(dir, fakeCipher, defaultMaxAgeSeconds = 100L)
            storage.write("s1", "payload")
            val file = dir.listFiles()!!.first()
            file.writeText("""{"data":"hacked","expiresAtMs":9999999999999}""")
            var failed = false
            try {
                // Force fresh instance without memory cache
                val fresh = PersistentSessionStorage(dir, fakeCipher, defaultMaxAgeSeconds = 100L)
                fresh.read("s1")
            } catch (_: NoSuchElementException) {
                failed = true
            }
            assertTrue(failed)
            assertFalse(file.exists())
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun googleTokenVerifierValidatesClaimsStrictly() {
        val clientId = "12345.apps.googleusercontent.com"
        val validJson = """
            {
              "iss": "https://accounts.google.com",
              "aud": "$clientId",
              "sub": "google-sub-999",
              "email": "User@Example.com",
              "email_verified": "true",
              "exp": "2000",
              "name": "Amir"
            }
        """.trimIndent()
        val ok = GoogleIdTokenVerifier.validateClaimsJson(validJson, clientId, nowEpochSeconds = 1000L)
        assertTrue(ok is GoogleTokenVerificationResult.Verified)
        val profile = (ok as GoogleTokenVerificationResult.Verified).profile
        assertEquals("google-sub-999", profile.sub)
        assertEquals("user@example.com", profile.email)
        assertEquals("Amir", profile.displayName)

        // Wrong audience rejected
        val wrongAud = GoogleIdTokenVerifier.validateClaimsJson(
            validJson.replace(clientId, "other.apps.googleusercontent.com"),
            clientId,
            nowEpochSeconds = 1000L
        )
        assertTrue(wrongAud is GoogleTokenVerificationResult.Failed)

        // Unverified email rejected
        val unverified = GoogleIdTokenVerifier.validateClaimsJson(
            validJson.replace(""""email_verified": "true"""", """"email_verified": "false""""),
            clientId,
            nowEpochSeconds = 1000L
        )
        assertTrue(unverified is GoogleTokenVerificationResult.Failed)

        // Expired token rejected
        val expired = GoogleIdTokenVerifier.validateClaimsJson(validJson, clientId, nowEpochSeconds = 2001L)
        assertTrue(expired is GoogleTokenVerificationResult.Failed)
    }
}
