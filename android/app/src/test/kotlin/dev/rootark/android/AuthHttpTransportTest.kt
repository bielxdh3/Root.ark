package dev.rootark.android

import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.IOException
import java.io.File
import java.io.InputStream
import java.math.BigDecimal
import java.math.BigInteger
import java.net.HttpURLConnection
import java.net.URL
import java.nio.charset.StandardCharsets
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong
import dev.rootark.core.auth.ServerOrigin
import dev.rootark.core.sync.ReadOnlyFileListPolicy

class AuthHttpTransportTest {
    private class FakeListConnection(
        url: URL,
        private val payload: ByteArray,
        private val status: Int = 200,
        private val mimeType: String? = "application/json; charset=utf-8",
        private val declaredLength: Long = payload.size.toLong(),
        private val encoding: String? = null,
    ) : HttpURLConnection(url) {
        var disconnected = false
        var bodyOpened = 0

        override fun connect() = Unit
        override fun disconnect() { disconnected = true }
        override fun usingProxy() = false
        override fun getResponseCode() = status
        override fun getContentType() = mimeType
        override fun getContentEncoding(): String? = encoding
        override fun getContentLengthLong() = declaredLength
        override fun getInputStream(): InputStream = java.io.ByteArrayInputStream(payload).also { bodyOpened++ }
    }

    private fun capturedList(): JSONObject {
        val path = System.getProperty("rootark.fixture") ?: error("Missing inert sync fixture")
        return JSONObject(File(path).readText(Charsets.UTF_8))
            .getJSONObject("responses").getJSONObject("sync.list.200").getJSONObject("body")
    }

    @Test
    fun `fixture list uses bounded authenticated GET and returns metadata only`() {
        val origin = ServerOrigin.parse("https://sync.example.test")
        val fixture = capturedList()
        val sourceRecord = fixture.getJSONArray("objects").getJSONObject(0)
        val protectedValues = listOf("ciphertext", "nonce", "tag", "aad", "authorization")
            .mapNotNull { field -> sourceRecord.optString(field).takeIf { sourceRecord.has(field) } }
        val payload = fixture.toString().toByteArray(StandardCharsets.UTF_8)
        val connection = FakeListConnection(URL("https://sync.example.test/sync/v1/objects"), payload)
        val transport = AuthHttpTransport(openSyncConnection = { connection })

        val rows = transport.listSyncObjects(origin, "inert-session-token")

        assertEquals(1, rows.size)
        assertEquals("readme.txt", rows.single().name)
        assertEquals("docs/readme.txt", rows.single().path)
        assertEquals(5L, rows.single().size)
        assertFalse(rows.single().deleted)
        val display = listOf(rows.single().name, rows.single().path, rows.single().contentType).joinToString()
        assertTrue(protectedValues.none { it.isNotEmpty() && display.contains(it) })
        assertEquals("GET", connection.requestMethod)
        assertEquals("Bearer inert-session-token", connection.getRequestProperty("Authorization"))
        assertEquals("identity", connection.getRequestProperty("Accept-Encoding"))
        assertEquals("no-store", connection.getRequestProperty("Cache-Control"))
        assertFalse(connection.instanceFollowRedirects)
        assertFalse(connection.useCaches)
        assertEquals(1, connection.bodyOpened)
        assertTrue(connection.disconnected)
    }

    @Test
    fun `listing authorization errors do not read a response body or follow redirects`() {
        val origin = ServerOrigin.parse("https://sync.example.test")
        for (status in listOf(301, 302, 401, 403, 404, 500)) {
            val connection = FakeListConnection(
                URL("https://sync.example.test/sync/v1/objects"),
                ByteArray(0), status,
            )
            val failure = assertThrows(dev.rootark.core.sync.RootArkApiException::class.java) {
                AuthHttpTransport(openSyncConnection = { connection }).listSyncObjects(origin, "inert-session-token")
            }
            assertEquals(status, failure.statusCode)
            assertEquals(0, connection.bodyOpened)
            assertFalse(connection.instanceFollowRedirects)
            assertTrue(connection.disconnected)
        }
    }

    @Test
    fun `listing refuses declared and streamed bodies over one mebibyte`() {
        val origin = ServerOrigin.parse("https://sync.example.test")
        val tooLarge = ReadOnlyFileListPolicy.MAX_RESPONSE_BYTES + 1
        val declared = FakeListConnection(
            URL("https://sync.example.test/sync/v1/objects"), ByteArray(0), declaredLength = tooLarge.toLong(),
        )
        assertThrows(SyncListingLimitException::class.java) {
            AuthHttpTransport(openSyncConnection = { declared }).listSyncObjects(origin, "inert-session-token")
        }
        assertEquals(0, declared.bodyOpened)
        assertTrue(declared.disconnected)

        val streamed = FakeListConnection(
            URL("https://sync.example.test/sync/v1/objects"), ByteArray(tooLarge), declaredLength = -1L,
        )
        assertThrows(SyncListingLimitException::class.java) {
            AuthHttpTransport(openSyncConnection = { streamed }).listSyncObjects(origin, "inert-session-token")
        }
        assertEquals(1, streamed.bodyOpened)
        assertTrue(streamed.disconnected)
    }

    @Test
    fun `listing requires JSON identity encoded responses`() {
        val origin = ServerOrigin.parse("https://sync.example.test")
        val payload = capturedList().toString().toByteArray(StandardCharsets.UTF_8)
        val responses = listOf(
            FakeListConnection(URL("https://sync.example.test/sync/v1/objects"), payload, mimeType = "text/html"),
            FakeListConnection(URL("https://sync.example.test/sync/v1/objects"), payload, encoding = "gzip"),
        )
        for (connection in responses) {
            assertThrows(SyncListingValidationException::class.java) {
                AuthHttpTransport(openSyncConnection = { connection }).listSyncObjects(origin, "inert-session-token")
            }
            assertEquals(0, connection.bodyOpened)
            assertTrue(connection.disconnected)
        }
    }

    @Test
    fun `malformed JSON is rejected as a listing validation failure`() {
        val origin = ServerOrigin.parse("https://sync.example.test")
        val connection = FakeListConnection(
            URL("https://sync.example.test/sync/v1/objects"), "{ unquoted malformed json }".toByteArray(),
        )
        val failure = assertThrows(SyncListingValidationException::class.java) {
            AuthHttpTransport(openSyncConnection = { connection }).listSyncObjects(origin, "inert-session-token")
        }
        assertTrue(failure is IOException)
        assertTrue(connection.disconnected)
    }

    @Test
    fun `adversarial slow-drip sync listing exhausts total response budget before EOF`() {
        val origin = ServerOrigin.parse("https://sync.example.test")
        val expected = """{"protocolVersion":2,"objects":[]}""".toByteArray(StandardCharsets.UTF_8)
        val elapsed = AtomicLong(0L)
        val reads = AtomicInteger(0)
        var offset = 0
        var disconnected = false
        // Each successful socket read supplies data in under its 10-second
        // per-read timeout. Without a cumulative BODY deadline this stream
        // can keep the authenticated listing worker alive indefinitely.
        val dripper = object : InputStream() {
            override fun read(): Int = if (offset < expected.size) {
                reads.incrementAndGet()
                elapsed.addAndGet(4_000_000_000L)
                expected[offset++].toInt() and 0xff
            } else -1

            override fun read(buffer: ByteArray, start: Int, length: Int): Int {
                if (length == 0) return 0
                val next = read()
                if (next < 0) return -1
                buffer[start] = next.toByte()
                return 1
            }
        }
        val connection = object : HttpURLConnection(URL("https://sync.example.test/sync/v1/objects")) {
            override fun connect() = Unit
            override fun disconnect() { disconnected = true }
            override fun usingProxy() = false
            override fun getResponseCode() = 200
            override fun getContentType() = "application/json"
            override fun getContentEncoding(): String? = null
            override fun getContentLengthLong() = -1L
            override fun getInputStream() = dripper
        }
        val transport = AuthHttpTransport(
            openSyncConnection = { requested ->
                assertEquals("https://sync.example.test/sync/v1/objects", requested.toString())
                connection
            },
            monotonicNanos = elapsed::get,
        )
        val failure = assertThrows(SyncListingLimitException::class.java) {
            transport.listSyncObjects(origin, "independent-bearer")
        }
        assertTrue(failure.message?.contains("deadline") == true)
        assertEquals("the third short read crosses the body budget", 3, reads.get())
        assertEquals("Bearer independent-bearer", connection.getRequestProperty("Authorization"))
        assertTrue("failed listing must release the authenticated connection", disconnected)
    }

    private fun createValidSyncListing(): JSONObject {
        val json = JSONObject()
        json.put("protocolVersion", 2)
        val objects = org.json.JSONArray()
        val record = JSONObject().apply {
            put("protocolVersion", 2)
            put("objectId", "obj-1")
            put("operation", "create")
            put("tombstone", false)
            put("revision", JSONObject().put("counter", 1L).put("deviceId", "dev-1"))
            put("metadata", JSONObject().apply {
                put("name", "test.txt")
                put("path", "docs/test.txt")
                put("size", 100L)
                put("contentType", "text/plain")
            })
        }
        objects.put(record)
        json.put("objects", objects)
        return json
    }

    @Test
    fun `distinguishes size limit failure from validation failure`() {
        val sizeLimitEx = SyncListingLimitException("Sync listing exceeds limit")
        val validationEx = SyncListingValidationException("Invalid sync listing")

        assertTrue(sizeLimitEx is IOException)
        assertTrue(validationEx is IOException)
        assertTrue(sizeLimitEx is SyncListingLimitException)
        assertFalse(validationEx is SyncListingLimitException)
        assertTrue(validationEx is SyncListingValidationException)
        assertFalse(sizeLimitEx is SyncListingValidationException)
    }

    @Test
    fun `projectList rejects missing or non-string deviceId, objectId, and operation`() {
        val transport = AuthHttpTransport()

        // Missing deviceId
        val json1 = createValidSyncListing()
        json1.getJSONArray("objects").getJSONObject(0).getJSONObject("revision").remove("deviceId")
        assertThrows(SyncListingValidationException::class.java) {
            transport.projectList(json1)
        }

        // Non-string deviceId
        val json2 = createValidSyncListing()
        json2.getJSONArray("objects").getJSONObject(0).getJSONObject("revision").put("deviceId", 12345)
        assertThrows(SyncListingValidationException::class.java) {
            transport.projectList(json2)
        }

        // Blank deviceId
        val json3 = createValidSyncListing()
        json3.getJSONArray("objects").getJSONObject(0).getJSONObject("revision").put("deviceId", "   ")
        assertThrows(SyncListingValidationException::class.java) {
            transport.projectList(json3)
        }

        // Missing objectId
        val json4 = createValidSyncListing()
        json4.getJSONArray("objects").getJSONObject(0).remove("objectId")
        assertThrows(SyncListingValidationException::class.java) {
            transport.projectList(json4)
        }

        // Non-string objectId
        val json5 = createValidSyncListing()
        json5.getJSONArray("objects").getJSONObject(0).put("objectId", 999)
        assertThrows(SyncListingValidationException::class.java) {
            transport.projectList(json5)
        }

        // Missing operation
        val json6 = createValidSyncListing()
        json6.getJSONArray("objects").getJSONObject(0).remove("operation")
        assertThrows(SyncListingValidationException::class.java) {
            transport.projectList(json6)
        }

        // Non-string operation
        val json7 = createValidSyncListing()
        json7.getJSONArray("objects").getJSONObject(0).put("operation", true)
        assertThrows(SyncListingValidationException::class.java) {
            transport.projectList(json7)
        }
    }

    @Test
    fun `projectList rejects Double and Float in counter and size`() {
        val transport = AuthHttpTransport()

        // Double in counter
        val json1 = createValidSyncListing()
        json1.getJSONArray("objects").getJSONObject(0).getJSONObject("revision").put("counter", 10.0)
        assertThrows(SyncListingValidationException::class.java) {
            transport.projectList(json1)
        }

        // Overflowed Double in counter
        val json2 = createValidSyncListing()
        json2.getJSONArray("objects").getJSONObject(0).getJSONObject("revision").put("counter", 1e308)
        assertThrows(SyncListingValidationException::class.java) {
            transport.projectList(json2)
        }

        // Double in size
        val json3 = createValidSyncListing()
        json3.getJSONArray("objects").getJSONObject(0).getJSONObject("metadata").put("size", 100.0)
        assertThrows(SyncListingValidationException::class.java) {
            transport.projectList(json3)
        }

        // Direct parser checks
        assertNull(transport.parseNonNegativeLong(10.0))
        assertNull(transport.parseNonNegativeLong(1e308))
        assertNull(transport.parseNonNegativeLong(10.0f))
        assertThrows(SyncListingValidationException::class.java) {
            transport.optionalLong(JSONObject().put("size", 10.0), "size")
        }
    }

    @Test
    fun `number parsing accepts BigInteger greater than 2^53 that fits in Long`() {
        val transport = AuthHttpTransport()
        val bigVal = BigInteger("9007199254740993") // 2^53 + 1

        val json = createValidSyncListing()
        json.getJSONArray("objects").getJSONObject(0).getJSONObject("revision").put("counter", bigVal)
        json.getJSONArray("objects").getJSONObject(0).getJSONObject("metadata").put("size", bigVal)

        val rows = transport.projectList(json)
        assertEquals(1, rows.size)
        assertEquals(9007199254740993L, rows[0].size)
        assertEquals(9007199254740993L, transport.parseNonNegativeLong(bigVal))
    }

    @Test
    fun `number parsing rejects BigInteger overflowing Long`() {
        val transport = AuthHttpTransport()
        val overflowBi = BigInteger("9223372036854775808") // Long.MAX_VALUE + 1

        val json1 = createValidSyncListing()
        json1.getJSONArray("objects").getJSONObject(0).getJSONObject("revision").put("counter", overflowBi)
        assertThrows(SyncListingValidationException::class.java) {
            transport.projectList(json1)
        }

        val json2 = createValidSyncListing()
        json2.getJSONArray("objects").getJSONObject(0).getJSONObject("metadata").put("size", overflowBi)
        assertThrows(SyncListingValidationException::class.java) {
            transport.projectList(json2)
        }

        assertNull(transport.parseNonNegativeLong(overflowBi))
        assertThrows(SyncListingValidationException::class.java) {
            transport.optionalLong(JSONObject().put("size", overflowBi), "size")
        }
    }

    @Test
    fun `number parsing rejects fractional BigDecimal and accepts integral BigDecimal`() {
        val transport = AuthHttpTransport()
        val frac = BigDecimal("100.5")

        val json1 = createValidSyncListing()
        json1.getJSONArray("objects").getJSONObject(0).getJSONObject("metadata").put("size", frac)
        assertThrows(SyncListingValidationException::class.java) {
            transport.projectList(json1)
        }

        val json2 = createValidSyncListing()
        json2.getJSONArray("objects").getJSONObject(0).getJSONObject("revision").put("counter", frac)
        assertThrows(SyncListingValidationException::class.java) {
            transport.projectList(json2)
        }

        assertNull(transport.parseNonNegativeLong(frac))
        assertThrows(SyncListingValidationException::class.java) {
            transport.optionalLong(JSONObject().put("size", frac), "size")
        }

        // Integral BigDecimal with trailing zeroes should be accepted
        val integral = BigDecimal("5000.00")
        val json3 = createValidSyncListing()
        json3.getJSONArray("objects").getJSONObject(0).getJSONObject("revision").put("counter", integral)
        json3.getJSONArray("objects").getJSONObject(0).getJSONObject("metadata").put("size", integral)

        val rows = transport.projectList(json3)
        assertEquals(1, rows.size)
        assertEquals(5000L, rows[0].size)
        assertEquals(5000L, transport.parseNonNegativeLong(integral))
    }

    @Test
    fun `parseProtocolVersion respects exact contracts`() {
        val transport = AuthHttpTransport()

        // parseProtocolVersion
        assertEquals(2, transport.parseProtocolVersion(2))
        assertEquals(2, transport.parseProtocolVersion(2L))
        assertEquals(2, transport.parseProtocolVersion(BigInteger.valueOf(2)))
        assertEquals(2, transport.parseProtocolVersion(BigDecimal("2.0")))
        assertNull(transport.parseProtocolVersion(2.0))
        assertNull(transport.parseProtocolVersion(BigDecimal("2.5")))
        assertNull(transport.parseProtocolVersion(BigInteger("99999999999999999999")))
        assertNull(transport.parseProtocolVersion("2"))

    }

    @Test
    fun `extreme-scale BigDecimal values reject cleanly without stripTrailingZeros DoS`() {
        val transport = AuthHttpTransport()
        val hugePositive = BigDecimal("1e100000000")
        val tinyNegativeScale = BigDecimal("1e-100000000")
        val zeroHugeScale = BigDecimal("0e-100000000")

        assertNull(transport.parseProtocolVersion(hugePositive))
        assertNull(transport.parseProtocolVersion(tinyNegativeScale))
        assertEquals(0, transport.parseProtocolVersion(zeroHugeScale))
        assertNull(transport.parseNonNegativeLong(hugePositive))
        assertNull(transport.parseNonNegativeLong(tinyNegativeScale))
        assertEquals(0L, transport.parseNonNegativeLong(zeroHugeScale))

        val jsonHuge = createValidSyncListing()
        jsonHuge.getJSONArray("objects").getJSONObject(0).getJSONObject("metadata").put("size", hugePositive)
        assertThrows(SyncListingValidationException::class.java) {
            transport.projectList(jsonHuge)
        }
    }
}
