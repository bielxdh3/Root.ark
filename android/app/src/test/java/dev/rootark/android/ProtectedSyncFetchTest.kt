package dev.rootark.android

import dev.rootark.core.auth.ServerOrigin
import dev.rootark.core.sync.OfflineSession
import dev.rootark.core.sync.LoginOutcome
import dev.rootark.core.sync.PinnedSyncReadContext
import dev.rootark.core.sync.ProtectedSyncException
import dev.rootark.core.sync.RootArkApiException
import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.IOException
import java.io.InputStream
import java.net.URL
import java.net.URLConnection
import java.security.Principal
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.SecureRandom
import java.security.Signature
import java.security.cert.Certificate
import java.nio.file.Files
import java.util.Base64
import java.util.concurrent.atomic.AtomicLong
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec
import javax.net.ssl.HttpsURLConnection

class ProtectedSyncFetchTest {
    private val origin = ServerOrigin.parse("https://files.example.org:9443")
    private val session = LoginOutcome.Authenticated(
        "disposable-test-session", "alice", "user", mapOf("listFiles" to true)
    )
    private val response: ByteArray by lazy {
        val path = System.getProperty("rootark.fixture") ?: error("Missing captured Node HTTP fixture")
        val fixture = JSONObject(File(path).readText(Charsets.UTF_8))
        fixture.getJSONObject("responses").getJSONObject("sync.get.200")
            .getJSONObject("body").toString().toByteArray(Charsets.UTF_8)
    }
    private val base64 = Base64.getUrlEncoder().withoutPadding()
    private fun ByteArray.base64Url() = base64.encodeToString(this)
    private fun digest(bytes: ByteArray) = MessageDigest.getInstance("SHA-256").digest(bytes).base64Url()

    private fun JSONObject.toPlainMap(): Map<String, Any?> {
        val result = LinkedHashMap<String, Any?>()
        val names = keys()
        while (names.hasNext()) {
            val name = names.next()
            result[name] = jsonValueToPlain(get(name))
        }
        return result
    }

    private fun jsonValueToPlain(value: Any?): Any? {
        if (value === JSONObject.NULL) return null
        return when (value) {
            is JSONObject -> value.toPlainMap()
            is JSONArray -> (0 until value.length()).map { index -> jsonValueToPlain(value.get(index)) }
            else -> value
        }
    }

    /** Independent test-only deterministic RFC 8949 CBOR encoder; no production crypto helpers. */
    private fun canonicalCbor(value: Any?): ByteArray {
        val out = ByteArrayOutputStream()
        fun header(type: Int, size: Long) {
            require(size >= 0)
            when {
                size < 24 -> out.write((type shl 5) or size.toInt())
                size <= 255 -> { out.write((type shl 5) or 24); out.write(size.toInt()) }
                size <= 65535 -> {
                    out.write((type shl 5) or 25)
                    out.write((size shr 8).toInt())
                    out.write(size.toInt())
                }
                size <= 0xffffffffL -> {
                    out.write((type shl 5) or 26)
                    for (shift in 24 downTo 0 step 8) out.write((size shr shift).toInt())
                }
                else -> {
                    out.write((type shl 5) or 27)
                    for (shift in 56 downTo 0 step 8) out.write((size shr shift).toInt())
                }
            }
        }
        fun encode(item: Any?) {
            when (item) {
                null -> out.write(0xf6)
                is Boolean -> out.write(if (item) 0xf5 else 0xf4)
                is Int -> header(0, item.toLong())
                is Long -> header(0, item)
                is String -> {
                    val bytes = item.toByteArray(Charsets.UTF_8)
                    header(3, bytes.size.toLong())
                    out.write(bytes)
                }
                is Map<*, *> -> {
                    val pairs = item.entries.map { entry ->
                        val key = entry.key as String
                        key to entry.value
                    }.sortedWith { a, b ->
                        val left = a.first.toByteArray(Charsets.UTF_8)
                        val right = b.first.toByteArray(Charsets.UTF_8)
                        val sizeDiff = left.size.compareTo(right.size)
                        if (sizeDiff != 0) sizeDiff else {
                            var diff = 0
                            for (i in left.indices) {
                                diff = (left[i].toInt() and 255) - (right[i].toInt() and 255)
                                if (diff != 0) break
                            }
                            diff
                        }
                    }
                    header(5, pairs.size.toLong())
                    for ((key, itemValue) in pairs) {
                        encode(key)
                        encode(itemValue)
                    }
                }
                else -> error("Unsupported test-only CBOR data")
            }
        }
        encode(value)
        return out.toByteArray()
    }

    private class SecureResponse(
        url: URL, var status: Int = 200, var payload: ByteArray = ByteArray(0),
        var mime: String? = "application/json; charset=utf-8",
        var encoding: String? = null, var declaredSize: Long = -1L,
    ) : HttpsURLConnection(url) {
        var opened = 0
        var disconnected = false
        var forcedStream: java.io.InputStream? = null
        override fun getResponseCode(): Int = status
        override fun getInputStream(): java.io.InputStream =
            (forcedStream ?: ByteArrayInputStream(payload)).also { opened++ }
        override fun getContentType(): String? = mime
        override fun getContentEncoding(): String? = encoding
        override fun getContentLengthLong(): Long = declaredSize
        override fun disconnect() { disconnected = true }
        override fun usingProxy() = false
        override fun connect() = Unit
        override fun getCipherSuite() = "TLS_AES_128_GCM_SHA256"
        override fun getLocalCertificates(): Array<Certificate>? = null
        override fun getServerCertificates(): Array<Certificate> = emptyArray()
        override fun getPeerPrincipal(): Principal = Principal { "CN=test" }
        override fun getLocalPrincipal(): Principal? = null
    }

    @Test fun signedCiphertextGetNeverAcceptsAnEofDeliveredAfterTheAbsoluteDeadline() {
        var nowNanos = 0L
        var reads = 0
        val sealed = response
        val stream = object : java.io.InputStream() {
            override fun read(): Int = throw AssertionError("Expected bulk read")
            override fun read(buffer: ByteArray, offset: Int, length: Int): Int {
                reads++
                // Each 9s read is below the transport's 10s idle timeout.
                // A successful body at t=9s followed by EOF at t=18s must not
                // be accepted as an authenticated GET within the 10s total cap.
                nowNanos += 9_000_000_000L
                if (reads == 1) {
                    require(sealed.size <= length)
                    sealed.copyInto(buffer, offset)
                    return sealed.size
                }
                return -1
            }
        }
        val connection = SecureResponse(origin.syncObjectUrl("fixture-object-1"), payload = sealed)
        connection.forcedStream = stream
        val fetch = ProtectedSyncFetch(clockNanos = { nowNanos }, openConnection = { connection })
        val failure = assertThrows(IOException::class.java) {
            fetch.fetchPacket(origin, session, "fixture-object-1", SessionCiphertextCache.MAX_PACKET_BYTES)
        }
        assertTrue(failure.message.orEmpty().contains("deadline"))
        assertEquals(2, reads)
        assertTrue(connection.disconnected)
    }

    private class Transport {
        var calls = 0
        var result: SecureResponse? = null
        var url: URL? = null
        fun open(url: URL): URLConnection {
            calls++
            this.url = url
            return (result ?: SecureResponse(url).also { result = it })
        }
    }

    @Test fun fetchesActualServerRecordWithBearerOverSingleBoundedHttpsGet() {
        val transport = Transport()
        val gateway = ProtectedSyncFetch { url ->
            transport.open(url).also { (it as SecureResponse).payload = response }
        }
        val record = gateway.fetchCiphertext(origin, session, "fixture-object-1")
        assertEquals("fixture-object-1", record.objectId)
        assertEquals("create", record.operation.wire)
        assertEquals("docs/readme.txt", record.metadata.path)
        assertNotNull(record.authorization)
        assertEquals(1, transport.calls)
        assertEquals("https://files.example.org:9443/sync/v1/objects/fixture-object-1", transport.url.toString())
        val conn = transport.result ?: error("unrecorded fake")
        assertEquals("GET", conn.requestMethod)
        assertEquals("Bearer disposable-test-session", conn.getRequestProperty("Authorization"))
        assertEquals("identity", conn.getRequestProperty("Accept-Encoding"))
        assertEquals("no-store", conn.getRequestProperty("Cache-Control"))
        assertFalse(conn.instanceFollowRedirects)
        assertFalse(conn.useCaches)
        assertTrue(conn.disconnected)
    }

    @Test fun signedServerHttpPacketCanBeSealedButCannotSupplyOfflineGrant() {
        val transport = Transport()
        val gateway = ProtectedSyncFetch { url ->
            transport.open(url).also { (it as SecureResponse).payload = response }
        }
        val packet = gateway.fetchPacket(origin, session, "fixture-object-1",
            SessionCiphertextCache.MAX_PACKET_BYTES)
        assertArrayEquals(response, packet.bytes)
        assertEquals("fixture-object-1", packet.record.objectId)
        val root = Files.createTempDirectory("rootark-cipher-http").toFile()
        val binding = OfflineSession("https://files.example.org:9443", "alice", "https-capture-session")
        val key = KeyGenerator.getInstance("AES").apply { init(256) }.generateKey()
        try {
            val cache = SessionCiphertextCache(root, binding, key)
            assertEquals("fixture-object-1", cache.save(binding, "fixture-object-1", packet.bytes).objectId)
            assertEquals("fixture-object-1", cache.inspect(binding, "fixture-object-1").objectId)
            assertFalse(VerifiedTextPreview(null).available)
            assertThrows(ProtectedSyncException::class.java) {
                VerifiedTextPreview(null).open(origin, session, "fixture-object-1")
            }
            cache.clear()
            assertTrue(root.listFiles().isNullOrEmpty())
        } finally {
            packet.bytes.fill(0)
            root.deleteRecursively()
        }
        assertTrue(transport.result!!.disconnected)

        val tooLarge = SecureResponse(origin.syncObjectUrl("fixture-object-1"), payload = response)
        val rejected = ProtectedSyncFetch { tooLarge }
        assertThrows(IOException::class.java) {
            rejected.fetchPacket(origin, session, "fixture-object-1", response.size - 1)
        }
        assertTrue(tooLarge.disconnected)
    }

    @Test fun repeatedSignedHttpsGetPreservesUiCacheWithoutErasingKeystore() {
        val responses = mutableListOf<SecureResponse>()
        val gateway = ProtectedSyncFetch { url ->
            SecureResponse(url, payload = response).also { responses.add(it) }
        }
        val binding = OfflineSession("https://files.example.org:9443", "alice", "same-login")
        val root = Files.createTempDirectory("rootark-cipher-duplicate-get").toFile()
        val key = KeyGenerator.getInstance("AES").apply { init(256) }.generateKey()
        try {
            val cache = SessionCiphertextCache(root, binding, key)
            val firstGet = gateway.fetchPacket(origin, session, "fixture-object-1", SessionCiphertextCache.MAX_PACKET_BYTES)
            val captured = try {
                cache.save(binding, "fixture-object-1", firstGet.bytes)
            } finally { firstGet.bytes.fill(0) }
            val firstSealed = File(root, "packet.bin").readBytes()

            val repeatedGet = gateway.fetchPacket(origin, session, "fixture-object-1", SessionCiphertextCache.MAX_PACKET_BYTES)
            val duplicate = try {
                assertThrows(DuplicateCiphertextCaptureException::class.java) {
                    cache.save(binding, "fixture-object-1", repeatedGet.bytes)
                }
            } finally { repeatedGet.bytes.fill(0) }
            var discarded = false
            assertEquals(CiphertextCaptureUiResult.ALREADY_CAPTURED,
                CiphertextCaptureFailurePolicy.handle(duplicate) {
                    discarded = true
                    cache.clear()
                })
            assertFalse(discarded)
            assertEquals(captured, cache.inspect(binding, "fixture-object-1"))
            assertArrayEquals(firstSealed, File(root, "packet.bin").readBytes())
            assertEquals(2, responses.size)
            assertTrue(responses.all { it.disconnected && it.requestMethod == "GET" })
            assertFalse(VerifiedTextPreview(null).available)
        } finally {
            root.deleteRecursively()
        }
    }

    @Test fun failsClosedBeforeNetworkForUnprovisionedTrustOrMissingListPermission() {
        val transport = Transport()
        val gateway = ProtectedSyncFetch(transport::open)
        var delivered = false
        assertThrows(ProtectedSyncException::class.java) {
            gateway.withVerifiedContent(origin, session, "fixture-object-1", TrustedContentGrantProvider { _, _ -> null }) {
                delivered = true
            }
        }
        assertFalse(delivered)
        assertEquals(0, transport.calls)

        val denied = session.copy(permissions = mapOf("listFiles" to false))
        assertThrows(ProtectedSyncException::class.java) {
            gateway.fetchCiphertext(origin, denied, "fixture-object-1")
        }
        assertEquals(0, transport.calls)
    }

    @Test fun refusesInvalidObjectIdsWithoutAnyNetworkAndNeverUsesHttp() {
        val transport = Transport()
        val gateway = ProtectedSyncFetch(transport::open)
        for (bad in listOf("../outside", "a/b", "%2f", "a?x=1", "..", ".", "", "a".repeat(161))) {
            assertThrows(IllegalArgumentException::class.java) {
                gateway.fetchCiphertext(origin, session, bad)
            }
        }
        assertThrows(IllegalArgumentException::class.java) {
            ServerOrigin.parse("http://files.example.org")
        }
        assertEquals(0, transport.calls)
    }

    @Test fun enforcesNoRedirectOrHttpErrorWithNoBodyLeaks() {
        for (status in listOf(301, 302, 307, 308, 401, 403, 404, 500)) {
            val transport = Transport()
            val fake = SecureResponse(origin.syncObjectUrl("fixture-object-1"), status = status)
            transport.result = fake
            val failure = assertThrows(RootArkApiException::class.java) {
                ProtectedSyncFetch(transport::open).fetchCiphertext(origin, session, "fixture-object-1")
            }
            assertEquals(status, failure.statusCode)
            assertEquals(0, fake.opened)
            assertFalse(fake.instanceFollowRedirects)
            assertTrue(fake.disconnected)
        }
    }

    @Test fun enforcesContentLengthStreamingLimitAndJsonContentType() {
        val cases = listOf(
            SecureResponse(origin.syncObjectUrl("fixture-object-1"), payload = response, declaredSize = ProtectedSyncFetch.MAX_RESPONSE_BYTES.toLong() + 1),
            SecureResponse(origin.syncObjectUrl("fixture-object-1"), payload = ByteArray(ProtectedSyncFetch.MAX_RESPONSE_BYTES + 1)),
            SecureResponse(origin.syncObjectUrl("fixture-object-1"), payload = response, encoding = "gzip"),
            SecureResponse(origin.syncObjectUrl("fixture-object-1"), payload = response, mime = "text/html"),
            SecureResponse(origin.syncObjectUrl("fixture-object-1"), payload = "{}".toByteArray()),
            SecureResponse(origin.syncObjectUrl("fixture-object-1"), payload = response + " {} ".toByteArray()),
            SecureResponse(origin.syncObjectUrl("fixture-object-1"), payload = JSONObject(String(response)).put("objectId", "other").toString().toByteArray()),
            SecureResponse(origin.syncObjectUrl("fixture-object-1"), payload = JSONObject(String(response)).put("unexpected", "injected").toString().toByteArray()),
            SecureResponse(origin.syncObjectUrl("fixture-object-1"), payload = JSONObject(String(response)).put("protocolVersion", 1).toString().toByteArray()),
            SecureResponse(origin.syncObjectUrl("fixture-object-1"), payload = response, mime = null),
        )
        for (fake in cases) {
            val gateway = ProtectedSyncFetch { fake }
            assertThrows(IOException::class.java) {
                gateway.fetchCiphertext(origin, session, "fixture-object-1")
            }
            assertTrue(fake.disconnected)
        }
    }

    @Test fun rejectsBodyThatFinishesAfterTotalReadDeadlineEvenWhenFinalReadIsEof() {
        val clock = AtomicLong(0L)
        val fake = SecureResponse(origin.syncObjectUrl("fixture-object-1"), payload = response)
        fake.forcedStream = object : InputStream() {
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

        val failure = assertThrows(IOException::class.java) {
            ProtectedSyncFetch(openConnection = { fake }, clockNanos = clock::get)
                .fetchCiphertext(origin, session, "fixture-object-1")
        }
        assertTrue("EOF after the total body budget must be rejected", failure.message?.contains("deadline") == true)
        assertEquals(1, fake.opened)
        assertTrue(fake.disconnected)
    }

    @Test fun actualHttpsGetRejectsAmbiguousDuplicateAndNonStandardJsonBeforeOrgJson() {
        val original = String(response, Charsets.UTF_8)
        assertTrue(original.contains("\"objectId\":"))
        val badBodies = listOf(
            original.replaceFirst("\"objectId\":", "\"objectId\":\"wrong\",\"objectId\":"),
            original.replaceFirst("\"objectId\":", "\"obj\\u0065ctId\":\"wrong\",\"objectId\":"),
            original.replaceFirst("\"authorization\":{", "\"authorization\":{\"deviceId\":\"wrong\","),
            original.replaceFirst("\"objectId\":", "\"objectId\"="),
            "/* comment */$original",
            original.replaceFirst("\"objectId\":", "'objectId':"),
            original.replaceFirst("\"objectId\":", "objectId:"),
            original.dropLast(1) + ",}",
            original.replaceFirst("\"objectId\":", "\"obj\\u\uFF10\uFF10\uFF16\uFF15ctId\":"),
        )
        badBodies.forEachIndexed { index, body ->
            val fake = SecureResponse(origin.syncObjectUrl("fixture-object-1"), payload = body.toByteArray(Charsets.UTF_8))
            assertThrows("Malformed response case $index", IOException::class.java) {
                ProtectedSyncFetch { fake }.fetchCiphertext(origin, session, "fixture-object-1")
            }
            assertTrue(fake.disconnected)
        }
    }

    @Test fun expiredOrUnpinnedContentCannotReachPlaintextCallbackAndCekIsCleared() {
        val source = JSONObject(String(response, Charsets.UTF_8))
        val proof = source.getJSONObject("authorization")
        val now = System.currentTimeMillis()
        val key = ByteArray(32) { 19 }
        val context = PinnedSyncReadContext(
            username = "alice", objectId = "fixture-object-1",
            fileId = "fixture-file-1", versionId = "fixture-version-1",
            compartmentId = "private", keyEpoch = "epoch-1",
            trustedDevicePublicKeys = mapOf("fixture-device-a" to proof.getString("publicKey")),
            revokedDeviceIds = setOf("fixture-device-a"),
            snapshotObtainedAtMillis = now - 5000L,
            snapshotValidUntilMillis = now + 20000L,
        )
        val fake = SecureResponse(origin.syncObjectUrl("fixture-object-1"), payload = response)
        val gateway = ProtectedSyncFetch { fake }
        var called = false
        assertThrows(ProtectedSyncException::class.java) {
            gateway.withVerifiedContent(
                origin, session, "fixture-object-1",
                TrustedContentGrantProvider { _, _ -> ProtectedContentGrant(context, key) },
            ) { called = true }
        }
        assertFalse(called)
        assertTrue(key.all { it == 0.toByte() })
        assertTrue(fake.disconnected)
    }

    @Test fun rejectsGrantIdentityMismatchBeforeFetchingAndErasesTransferredKey() {
        val transport = Transport()
        val gateway = ProtectedSyncFetch(transport::open)
        val now = System.currentTimeMillis()
        val disposableKey = ByteArray(32) { 42 }
        val badContext = PinnedSyncReadContext(
            username = "bob", objectId = "fixture-object-1",
            fileId = "fixture-file-1", versionId = "fixture-version-1",
            compartmentId = "private", keyEpoch = "epoch-1",
            trustedDevicePublicKeys = mapOf("fixture-device-a" to "independently-pinned-only"),
            revokedDeviceIds = emptySet(),
            snapshotObtainedAtMillis = now,
            snapshotValidUntilMillis = now + 30_000,
        )
        assertThrows(ProtectedSyncException::class.java) {
            gateway.withVerifiedContent(
                origin, session, "fixture-object-1",
                TrustedContentGrantProvider { _, _ -> ProtectedContentGrant(badContext, disposableKey) },
            ) { fail("Plaintext callback must remain gated") }
        }
        assertEquals(0, transport.calls)
        assertTrue(disposableKey.all { it == 0.toByte() })
    }

    @Test fun verifiedSignedHttpsObjectDecryptsInEphemeralCallbackAndWipesCekAndPlaintext() {
        val record = JSONObject(String(response, Charsets.UTF_8))
        val proof = record.getJSONObject("authorization")
        val keyPair = KeyPairGenerator.getInstance("Ed25519").generateKeyPair()
        val now = System.currentTimeMillis()
        val nonce = ByteArray(12).also { SecureRandom().nextBytes(it) }
        val cek = ByteArray(32).also { SecureRandom().nextBytes(it) }
        val expectedPlaintext = "hello".toByteArray(Charsets.UTF_8)
        val aad = Base64.getUrlDecoder().decode(record.getString("aad"))
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(cek, "AES"), GCMParameterSpec(128, nonce))
        cipher.updateAAD(aad)
        val encrypted = cipher.doFinal(expectedPlaintext)
        val ciphertext = encrypted.copyOfRange(0, encrypted.size - 16)
        val tag = encrypted.copyOfRange(encrypted.size - 16, encrypted.size)
        record.put("ciphertext", ciphertext.base64Url())
        record.put("nonce", nonce.base64Url())
        record.put("tag", tag.base64Url())
        proof.put("aadDigest", digest(aad))
        proof.put("ciphertextDigest", digest(ciphertext))
        proof.put("nonceDigest", digest(nonce))
        proof.put("tagDigest", digest(tag))
        proof.put("expiresAt", now + 60_000)
        proof.put("publicKey", keyPair.public.encoded.base64Url())
        proof.remove("signature")
        val unsigned: Map<String, Any?> = proof.toPlainMap()
        val signedBytes = "Root.ark/zk-1/authorization-manifest/v1".toByteArray(Charsets.US_ASCII) +
            byteArrayOf(0) + canonicalCbor(unsigned)
        val signer = Signature.getInstance("Ed25519")
        signer.initSign(keyPair.private)
        signer.update(signedBytes)
        proof.put("signature", signer.sign().base64Url())
        val context = PinnedSyncReadContext(
            username = "alice", objectId = "fixture-object-1",
            fileId = "fixture-file-1", versionId = "fixture-version-1",
            compartmentId = "private", keyEpoch = "epoch-1",
            trustedDevicePublicKeys = mapOf("fixture-device-a" to proof.getString("publicKey")),
            revokedDeviceIds = emptySet(),
            snapshotObtainedAtMillis = now - 2000L,
            snapshotValidUntilMillis = now + 30_000L,
        )
        val fake = SecureResponse(origin.syncObjectUrl("fixture-object-1"), payload = record.toString().toByteArray())
        val gateway = ProtectedSyncFetch { fake }
        val previewKey = cek.copyOf()
        var observed: ByteArray? = null
        var observedReference: ByteArray? = null
        gateway.withVerifiedContent(
            origin, session, "fixture-object-1",
            TrustedContentGrantProvider { _, _ -> ProtectedContentGrant(context, cek) },
        ) { bytes ->
            observed = bytes.copyOf()
            observedReference = bytes
        }
        assertArrayEquals(expectedPlaintext, observed)
        assertTrue(observedReference!!.all { it == 0.toByte() })
        assertTrue(cek.all { it == 0.toByte() })
        assertTrue(fake.disconnected)

        // The same real Ed25519/AES-GCM signed HTTP fixture reaches the user
        // interaction only through an independently supplied context and CEK.
        val viewer = VerifiedTextPreview(
            TrustedContentGrantProvider { username, id ->
                assertEquals("alice", username)
                assertEquals("fixture-object-1", id)
                ProtectedContentGrant(context, previewKey)
            },
            ProtectedSyncFetch {
                SecureResponse(origin.syncObjectUrl("fixture-object-1"), payload = record.toString().toByteArray())
            },
        )
        assertTrue(viewer.available)
        val text = viewer.open(origin, session, "fixture-object-1")
        try {
            assertEquals("hello", String(text))
        } finally {
            text.fill('\u0000')
        }
        assertTrue(previewKey.all { it == 0.toByte() })

        val invalid = JSONObject(record.toString()).put("ciphertext", "AAAA")
        val corruptedKey = ByteArray(32) { 11 }
        val corruptedViewer = VerifiedTextPreview(
            TrustedContentGrantProvider { _, _ -> ProtectedContentGrant(context, corruptedKey) },
            ProtectedSyncFetch {
                SecureResponse(origin.syncObjectUrl("fixture-object-1"), payload = invalid.toString().toByteArray())
            },
        )
        assertThrows(ProtectedSyncException::class.java) {
            corruptedViewer.open(origin, session, "fixture-object-1")
        }
        assertTrue(corruptedKey.all { it == 0.toByte() })

        for (status in listOf(401, 403)) {
            val deniedKey = ByteArray(32) { 7 }
            val deniedViewer = VerifiedTextPreview(
                TrustedContentGrantProvider { _, _ -> ProtectedContentGrant(context, deniedKey) },
                ProtectedSyncFetch {
                    SecureResponse(origin.syncObjectUrl("fixture-object-1"), status = status)
                },
            )
            val denied = assertThrows(RootArkApiException::class.java) {
                deniedViewer.open(origin, session, "fixture-object-1")
            }
            assertEquals(status, denied.statusCode)
            assertTrue(deniedKey.all { it == 0.toByte() })
        }

        // Simulates onStop while the bounded HTTPS request is in flight.
        // A consumed grant is erased, and no AES-GCM decrypt/preview runs
        // after foreground generation changes.
        val backgroundKey = ByteArray(32) { 17 }
        var checks = 0
        var networkOpens = 0
        val pausedViewer = VerifiedTextPreview(
            TrustedContentGrantProvider { _, _ -> ProtectedContentGrant(context, backgroundKey) },
            ProtectedSyncFetch {
                networkOpens++
                SecureResponse(origin.syncObjectUrl("fixture-object-1"), payload = record.toString().toByteArray())
            },
        )
        assertThrows(ProtectedSyncException::class.java) {
            pausedViewer.open(origin, session, "fixture-object-1") {
                checks++
                checks == 1
            }
        }
        assertEquals(1, networkOpens)
        assertTrue(backgroundKey.all { it == 0.toByte() })
    }

    @Test
    fun fileKeyIsWipedOnAllExitPathsIncludingInvalidContextAndFetchFailure() {
        val now = System.currentTimeMillis()
        val badKey = ByteArray(32) { 0x42.toByte() }
        val badContext = PinnedSyncReadContext(
            username = "wrong-user", objectId = "fixture-object-1",
            fileId = "fixture-file-1", versionId = "fixture-version-1",
            compartmentId = "private", keyEpoch = "epoch-1",
            trustedDevicePublicKeys = emptyMap(),
            revokedDeviceIds = emptySet(),
            snapshotObtainedAtMillis = now - 1000L,
            snapshotValidUntilMillis = now + 10_000L,
        )
        val gateway = ProtectedSyncFetch { error("Should not fetch") }
        try {
            gateway.withVerifiedContent(
                origin, session, "fixture-object-1",
                TrustedContentGrantProvider { _, _ -> ProtectedContentGrant(badContext, badKey) },
            ) {}
            fail("Expected ProtectedSyncException")
        } catch (_: ProtectedSyncException) {
            // Expected
        }
        assertTrue("Key must be zeroized on invalid context", badKey.all { it == 0.toByte() })

        val wrongSizeKey = ByteArray(16) { 0x55.toByte() }
        val validContext = PinnedSyncReadContext(
            username = "alice", objectId = "fixture-object-1",
            fileId = "fixture-file-1", versionId = "fixture-version-1",
            compartmentId = "private", keyEpoch = "epoch-1",
            trustedDevicePublicKeys = mapOf("dev" to "key"),
            revokedDeviceIds = emptySet(),
            snapshotObtainedAtMillis = now - 1000L,
            snapshotValidUntilMillis = now + 10_000L,
        )
        try {
            gateway.withVerifiedContent(
                origin, session, "fixture-object-1",
                TrustedContentGrantProvider { _, _ -> ProtectedContentGrant(validContext, wrongSizeKey) },
            ) {}
            fail("Expected ProtectedSyncException")
        } catch (_: ProtectedSyncException) {
            // Expected
        }
        assertTrue("Wrong-size key must be zeroized", wrongSizeKey.all { it == 0.toByte() })
    }
}
