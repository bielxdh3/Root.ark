package dev.rootark.android

import dev.rootark.core.auth.ServerOrigin
import dev.rootark.core.sync.LoginOutcome
import dev.rootark.core.sync.RootArkApiException
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test
import java.io.ByteArrayInputStream
import java.io.File
import java.io.InputStream
import java.net.URL
import java.net.URLConnection
import java.security.Principal
import java.security.cert.Certificate
import java.util.concurrent.atomic.AtomicLong
import javax.net.ssl.HttpsURLConnection

class ProtectedSyncFetchTest {
    private val origin = ServerOrigin.parse("https://files.example.org:9443")
    private val session = LoginOutcome.Authenticated(
        "disposable-test-session", "alice", "user", mapOf("listFiles" to true)
    )
    private val response: ByteArray by lazy {
        val path = System.getProperty("rootark.fixture") ?: error("Missing inert sync fixture")
        JSONObject(File(path).readText(Charsets.UTF_8))
            .getJSONObject("responses").getJSONObject("sync.get.200")
            .getJSONObject("body").toString().toByteArray(Charsets.UTF_8)
    }

    private class FakeHttpsResponse(
        url: URL,
        var status: Int = 200,
        var payload: ByteArray = ByteArray(0),
        var mime: String? = "application/json; charset=utf-8",
        var encoding: String? = null,
        var declaredSize: Long = -1L,
    ) : HttpsURLConnection(url) {
        var bodyOpened = 0
        var disconnected = false
        var bodyStream: InputStream? = null

        override fun getResponseCode(): Int = status
        override fun getInputStream(): InputStream = (bodyStream ?: ByteArrayInputStream(payload)).also { bodyOpened++ }
        override fun getContentType(): String? = mime
        override fun getContentEncoding(): String? = encoding
        override fun getContentLengthLong(): Long = declaredSize
        override fun disconnect() { disconnected = true }
        override fun usingProxy(): Boolean = false
        override fun connect() = Unit
        override fun getCipherSuite(): String = "TLS_AES_128_GCM_SHA256"
        override fun getLocalCertificates(): Array<Certificate>? = null
        override fun getServerCertificates(): Array<Certificate> = emptyArray()
        override fun getPeerPrincipal(): Principal = Principal { "CN=inert-test" }
        override fun getLocalPrincipal(): Principal? = null
    }

    @Test
    fun `fetch uses one bounded authenticated HTTPS GET and returns an untrusted record`() {
        var calls = 0
        var openedUrl: URL? = null
        var connection: FakeHttpsResponse? = null
        val fetch = ProtectedSyncFetch { url ->
            calls++
            openedUrl = url
            FakeHttpsResponse(url, payload = response).also { connection = it }
        }

        val record = fetch.fetchCiphertext(origin, session, "fixture-object-1")

        assertEquals("fixture-object-1", record.objectId)
        assertEquals("create", record.operation.wire)
        assertEquals("docs/readme.txt", record.metadata.path)
        assertNotNull(record.authorization)
        assertEquals(1, calls)
        assertEquals("https://files.example.org:9443/sync/v1/objects/fixture-object-1", openedUrl.toString())
        val used = connection ?: error("missing fake HTTPS connection")
        assertEquals("GET", used.requestMethod)
        assertEquals("Bearer disposable-test-session", used.getRequestProperty("Authorization"))
        assertEquals("identity", used.getRequestProperty("Accept-Encoding"))
        assertEquals("no-store", used.getRequestProperty("Cache-Control"))
        assertFalse(used.instanceFollowRedirects)
        assertFalse(used.useCaches)
        assertTrue(used.disconnected)
    }

    @Test
    fun `permission and object id checks fail before opening a connection`() {
        var calls = 0
        val fetch = ProtectedSyncFetch { url ->
            calls++
            FakeHttpsResponse(url)
        }
        val denied = session.copy(permissions = mapOf("listFiles" to false))
        assertThrows(java.io.IOException::class.java) {
            fetch.fetchCiphertext(origin, denied, "fixture-object-1")
        }
        for (bad in listOf("../outside", "a/b", "%2f", "a?x=1", "..", ".", "", "a".repeat(161))) {
            assertThrows(IllegalArgumentException::class.java) {
                fetch.fetchCiphertext(origin, session, bad)
            }
        }
        assertThrows(IllegalArgumentException::class.java) { ServerOrigin.parse("http://files.example.org") }
        assertEquals(0, calls)
    }

    @Test
    fun `HTTP errors and redirects never open or expose response bodies`() {
        for (status in listOf(301, 302, 307, 308, 401, 403, 404, 500)) {
            val fake = FakeHttpsResponse(origin.syncObjectUrl("fixture-object-1"), status = status)
            val failure = assertThrows(RootArkApiException::class.java) {
                ProtectedSyncFetch { fake }.fetchCiphertext(origin, session, "fixture-object-1")
            }
            assertEquals(status, failure.statusCode)
            assertEquals(0, fake.bodyOpened)
            assertFalse(fake.instanceFollowRedirects)
            assertTrue(fake.disconnected)
        }
    }

    @Test
    fun `response media type size encoding and record identity are validated`() {
        val badResponses = listOf(
            FakeHttpsResponse(origin.syncObjectUrl("fixture-object-1"), payload = response,
                declaredSize = ProtectedSyncFetch.MAX_RESPONSE_BYTES.toLong() + 1),
            FakeHttpsResponse(origin.syncObjectUrl("fixture-object-1"), payload = ByteArray(ProtectedSyncFetch.MAX_RESPONSE_BYTES + 1)),
            FakeHttpsResponse(origin.syncObjectUrl("fixture-object-1"), payload = response, encoding = "gzip"),
            FakeHttpsResponse(origin.syncObjectUrl("fixture-object-1"), payload = response, mime = "text/html"),
            FakeHttpsResponse(origin.syncObjectUrl("fixture-object-1"), payload = response, mime = null),
            FakeHttpsResponse(origin.syncObjectUrl("fixture-object-1"), payload = response + " {} ".toByteArray()),
            FakeHttpsResponse(origin.syncObjectUrl("fixture-object-1"), payload = JSONObject(String(response)).put("objectId", "other").toString().toByteArray()),
            FakeHttpsResponse(origin.syncObjectUrl("fixture-object-1"), payload = JSONObject(String(response)).put("unexpected", "injected").toString().toByteArray()),
        )
        for (fake in badResponses) {
            assertThrows(java.io.IOException::class.java) {
                ProtectedSyncFetch { fake }.fetchCiphertext(origin, session, "fixture-object-1")
            }
            assertTrue(fake.disconnected)
        }
    }

    @Test
    fun `body deadline is checked after EOF`() {
        val clock = AtomicLong(0L)
        val fake = FakeHttpsResponse(origin.syncObjectUrl("fixture-object-1"), payload = response)
        fake.bodyStream = object : InputStream() {
            private var offset = 0
            override fun read(): Int {
                if (offset < response.size) return response[offset++].toInt() and 0xff
                clock.set(ProtectedSyncFetch.BODY_READ_DEADLINE_NANOS + 1L)
                return -1
            }
            override fun read(buffer: ByteArray, start: Int, length: Int): Int {
                if (length == 0) return 0
                if (offset < response.size) {
                    val count = minOf(length, response.size - offset)
                    System.arraycopy(response, offset, buffer, start, count)
                    offset += count
                    return count
                }
                clock.set(ProtectedSyncFetch.BODY_READ_DEADLINE_NANOS + 1L)
                return -1
            }
        }
        val failure = assertThrows(java.io.IOException::class.java) {
            ProtectedSyncFetch(openConnection = { fake }, monotonicNanos = clock::get)
                .fetchCiphertext(origin, session, "fixture-object-1")
        }
        assertTrue(failure.message?.contains("deadline") == true)
        assertEquals(1, fake.bodyOpened)
        assertTrue(fake.disconnected)
    }
}
