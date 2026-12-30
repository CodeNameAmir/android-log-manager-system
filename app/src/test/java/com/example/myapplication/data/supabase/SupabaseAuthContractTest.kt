package com.example.myapplication.data.supabase

import com.example.myapplication.data.model.CloudProvider
import com.example.myapplication.service.isApiTokenForbiddenPath
import kotlinx.coroutines.runBlocking
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class SupabaseAuthContractTest {

    private class RecordingHttpTransport(
        private val responder: (url: String, headers: Map<String, String>, body: String) -> HttpResponseData
    ) : SupabaseHttpTransport {
        var lastUrl: String? = null
        var lastHeaders: Map<String, String> = emptyMap()
        var lastBody: String? = null

        override suspend fun postJson(
            url: String,
            headers: Map<String, String>,
            jsonBody: String
        ): HttpResponseData {
            lastUrl = url
            lastHeaders = headers
            lastBody = jsonBody
            return responder(url, headers, jsonBody)
        }
    }

    private val testConfigProvider = object : SupabaseConfigProvider {
        override fun isConfigured(): Boolean = true
        override fun supabaseUrl(): String = "https://example.supabase.co"
        override fun anonKey(): String = "anon-test-key"
    }

    private fun createService(transport: SupabaseHttpTransport): SupabaseLogService {
        return SupabaseLogService(
            httpTransport = transport,
            configProvider = testConfigProvider
        )
    }

    @Test
    fun `requestPasswordReset sends action and returns non-enumerating 200`() = runBlocking {
        val transport = RecordingHttpTransport { _, _, _ ->
            HttpResponseData(
                statusCode = 200,
                body = """{"ok":true,"message":"If an account exists for that email, a password reset code has been sent."}"""
            )
        }
        val service = createService(transport)

        val result = service.requestPasswordReset("user@example.com", "turnstile-tok")

        assertTrue(result is SupabasePasswordResetRequestResult.Success)
        assertEquals("https://example.supabase.co/functions/v1/public-auth", transport.lastUrl)
        assertEquals("anon-test-key", transport.lastHeaders["apikey"])
        val body = Json.parseToJsonElement(transport.lastBody!!).jsonObject
        assertEquals("request_password_reset", body["action"]?.jsonPrimitive?.content)
        assertEquals("user@example.com", body["email"]?.jsonPrimitive?.content)
        assertEquals("turnstile-tok", body["turnstile_token"]?.jsonPrimitive?.content)
    }

    @Test
    fun `requestPasswordReset maps 429 OTP_COOLDOWN and 502 EMAIL_DELIVERY_FAILED`() = runBlocking {
        val cooldownTransport = RecordingHttpTransport { _, _, _ ->
            HttpResponseData(
                statusCode = 429,
                body = """{"ok":false,"code":"OTP_COOLDOWN","message":"Please wait before requesting another code."}"""
            )
        }
        val cooldownRes = createService(cooldownTransport).requestPasswordReset("user@example.com", "tok")
        assertTrue(cooldownRes is SupabasePasswordResetRequestResult.Failure)
        assertEquals("OTP_COOLDOWN", (cooldownRes as SupabasePasswordResetRequestResult.Failure).code)

        val failTransport = RecordingHttpTransport { _, _, _ ->
            HttpResponseData(
                statusCode = 502,
                body = """{"ok":false,"code":"EMAIL_DELIVERY_FAILED","message":"Unable to deliver email."}"""
            )
        }
        val failRes = createService(failTransport).requestPasswordReset("user@example.com", "tok")
        assertTrue(failRes is SupabasePasswordResetRequestResult.Failure)
        assertEquals("EMAIL_DELIVERY_FAILED", (failRes as SupabasePasswordResetRequestResult.Failure).code)
    }

    @Test
    fun `resetPassword succeeds and handles OTP error codes`() = runBlocking {
        val okTransport = RecordingHttpTransport { _, _, _ ->
            HttpResponseData(
                statusCode = 200,
                body = """{"ok":true,"code":"PASSWORD_RESET","message":"Password reset successfully."}"""
            )
        }
        val okService = createService(okTransport)
        val okRes = okService.resetPassword("user@example.com", "123456", "newSecret123")
        assertTrue(okRes is SupabasePasswordResetResult.Success)
        assertEquals("https://example.supabase.co/rest/v1/rpc/lb_reset_password", okTransport.lastUrl)

        val badOtpTransport = RecordingHttpTransport { _, _, _ ->
            HttpResponseData(
                statusCode = 200,
                body = """{"ok":false,"code":"INVALID_OTP","message":"Invalid code."}"""
            )
        }
        val badRes = createService(badOtpTransport).resetPassword("user@example.com", "000000", "newSecret123")
        assertTrue(badRes is SupabasePasswordResetResult.Failure)
        assertEquals("INVALID_OTP", (badRes as SupabasePasswordResetResult.Failure).code)

        val expiredTransport = RecordingHttpTransport { _, _, _ ->
            HttpResponseData(
                statusCode = 200,
                body = """{"ok":false,"code":"OTP_EXPIRED","message":"Expired."}"""
            )
        }
        assertEquals(
            "OTP_EXPIRED",
            (createService(expiredTransport).resetPassword("user@example.com", "123456", "newSecret123") as SupabasePasswordResetResult.Failure).code
        )

        val lockedTransport = RecordingHttpTransport { _, _, _ ->
            HttpResponseData(
                statusCode = 200,
                body = """{"ok":false,"code":"OTP_LOCKED","message":"Locked."}"""
            )
        }
        assertEquals(
            "OTP_LOCKED",
            (createService(lockedTransport).resetPassword("user@example.com", "123456", "newSecret123") as SupabasePasswordResetResult.Failure).code
        )
    }

    @Test
    fun `setPassword rotates token and handles PASSWORD_ALREADY_SET`() = runBlocking {
        var updatedToken: String? = null
        val okTransport = RecordingHttpTransport { _, _, _ ->
            HttpResponseData(
                statusCode = 200,
                body = """{"ok":true,"token":"rotated-tok","user":{"id":"u1","username":"alice","email":"alice@example.com","must_change_password":false,"has_password":true}}"""
            )
        }
        val service = createService(okTransport)
        service.setSessionToken("old-tok")
        service.setScopedTokenUpdatedListener { _, token -> updatedToken = token }

        val res = service.setPassword("secret1234")
        assertTrue(res.success)
        assertEquals("rotated-tok", res.newToken)
        assertEquals("rotated-tok", updatedToken)
        assertEquals("alice@example.com", res.user?.email)
        assertEquals(true, res.user?.hasPassword)

        val alreadySetTransport = RecordingHttpTransport { _, _, _ ->
            HttpResponseData(
                statusCode = 200,
                body = """{"ok":false,"code":"PASSWORD_ALREADY_SET","message":"Password already set."}"""
            )
        }
        val alreadyService = createService(alreadySetTransport)
        alreadyService.setSessionToken("old-tok")
        val failRes = alreadyService.setPassword("secret1234")
        assertFalse(failRes.success)
        assertEquals("PASSWORD_ALREADY_SET", failRes.code)
    }

    @Test
    fun `changeUsername validates format, reserved admin, and handles USERNAME_TAKEN`() = runBlocking {
        val transport = RecordingHttpTransport { _, _, _ ->
            HttpResponseData(
                statusCode = 200,
                body = """{"ok":true,"code":"USERNAME_CHANGED","message":"Username updated.","user":{"id":"u1","username":"alice_dev","email":"alice@example.com","must_change_password":false,"has_password":true}}"""
            )
        }
        val service = createService(transport)
        service.setSessionToken("tok-1")

        // Invalid format rejected client-side
        val invalid = service.changeUsername("_badname")
        assertFalse(invalid.success)
        assertEquals("INVALID_USERNAME", invalid.code)
        assertNull(transport.lastUrl)

        // Reserved admin rejected client-side
        val reserved = service.changeUsername("Admin")
        assertFalse(reserved.success)
        assertEquals("RESERVED_USERNAME", reserved.code)
        assertNull(transport.lastUrl)

        // Valid change hits RPC
        val ok = service.changeUsername("Alice_Dev")
        assertTrue(ok.success)
        assertEquals("alice_dev", ok.username)
        assertEquals("https://example.supabase.co/rest/v1/rpc/lb_change_username", transport.lastUrl)

        // Server collision USERNAME_TAKEN
        val takenTransport = RecordingHttpTransport { _, _, _ ->
            HttpResponseData(
                statusCode = 200,
                body = """{"ok":false,"code":"USERNAME_TAKEN","message":"Already taken."}"""
            )
        }
        val takenService = createService(takenTransport)
        takenService.setSessionToken("tok-1")
        val taken = takenService.changeUsername("bob.smith")
        assertFalse(taken.success)
        assertEquals("USERNAME_TAKEN", taken.code)
    }

    @Test
    fun `login and loginWithGoogle parse email and has_password`() = runBlocking {
        val googleTransport = RecordingHttpTransport { _, _, _ ->
            HttpResponseData(
                statusCode = 200,
                body = """{"token":"g-tok","user":{"id":"g1","username":"jane.doe","email":"jane.doe@gmail.com","must_change_password":false,"has_password":false}}"""
            )
        }
        val googleRes = createService(googleTransport).loginWithGoogle("id-token-123")
        assertTrue(googleRes is SupabaseLoginResult.Success)
        val googleUser = (googleRes as SupabaseLoginResult.Success).user
        assertEquals("jane.doe@gmail.com", googleUser.email)
        assertFalse(googleUser.hasPassword)

        val loginTransport = RecordingHttpTransport { _, _, _ ->
            HttpResponseData(
                statusCode = 200,
                body = """{"token":"l-tok","user":{"id":"u1","username":"jane","email":"jane@example.com","must_change_password":false,"has_password":true}}"""
            )
        }
        val loginRes = createService(loginTransport).login("jane", "pass123")
        assertTrue(loginRes is SupabaseLoginResult.Success)
        val loginUser = (loginRes as SupabaseLoginResult.Success).user
        assertEquals("jane@example.com", loginUser.email)
        assertTrue(loginUser.hasPassword)
    }

    @Test
    fun `stale UNAUTHORIZED response does not wipe newer session after epoch changes`() = runBlocking {
        var expiredCalls = 0
        lateinit var service: SupabaseLogService
        val transport = RecordingHttpTransport { _, _, _ ->
            // Simulate user signing into a brand-new session while the older request was in flight.
            service.setSessionToken("newer-token")
            HttpResponseData(
                statusCode = 401,
                body = """{"message":"UNAUTHORIZED: Session expired"}"""
            )
        }
        service = createService(transport)
        service.setActiveProvider(CloudProvider.SUPABASE)
        service.setSessionToken("older-token")
        service.setScopedSessionExpiredWithReasonListener { _, _ -> expiredCalls += 1 }

        val res = service.changeUsername("new_name")
        assertFalse(res.success)
        assertEquals(0, expiredCalls)
        assertEquals("newer-token", service.getActiveToken())
    }

    @Test
    fun `api tokens are blocked on set-password and change-username`() {
        assertTrue(isApiTokenForbiddenPath("/api/set-password"))
        assertTrue(isApiTokenForbiddenPath("/api/change-username"))
        assertTrue(isApiTokenForbiddenPath("/api/change-password"))
        assertFalse(isApiTokenForbiddenPath("/api/logs"))
    }
}
