package dev.rootark.android

import dev.rootark.core.auth.ServerOrigin
import dev.rootark.core.sync.ReadOnlyFileListPolicy
import dev.rootark.core.sync.ReadOnlyFileRow
import dev.rootark.core.sync.LoginOutcome
import dev.rootark.core.sync.RootArkApiException
import java.io.ByteArrayOutputStream
import java.io.IOException
import java.math.BigDecimal
import java.math.BigInteger
import java.net.HttpURLConnection
import java.net.URL
import java.nio.charset.StandardCharsets
import java.nio.ByteBuffer
import java.nio.charset.CodingErrorAction
import java.nio.charset.CharacterCodingException
import org.json.JSONTokener
import org.json.JSONObject

internal open class SyncListingException(message: String, cause: Throwable? = null) : IOException(message, cause)
internal class SyncListingLimitException(message: String) : SyncListingException(message)
internal class SyncListingValidationException(message: String, cause: Throwable? = null) : SyncListingException(message, cause)

/** HTTP adapter for login, TOTP and the bounded read-only sync listing. */
internal class AuthHttpTransport(
    private val openSyncConnection: (URL) -> HttpURLConnection = { it.openConnection() as HttpURLConnection },
    private val monotonicNanos: () -> Long = System::nanoTime,
) {
    companion object {
        private const val MAX_SYNC_LIST_BODY_DURATION_NANOS = 10_000_000_000L
        private val BEARER_TOKEN = Regex("[A-Za-z0-9._~-]{1,4096}")
    }

    fun login(origin: ServerOrigin, username: String, password: String): LoginOutcome {
        val (status, json) = post(origin.loginUrl(), JSONObject().put("username", username).put("password", password))
        if (status == 403) {
            if (json.opt("enrollmentRequired") != true) throw RootArkApiException(status)
            return LoginOutcome.EnrollmentRequired(
                true, requiredString(json, "token"), requiredString(json, "username"), requiredPositiveInt(json, "expiresIn")
            )
        }
        if (json.opt("challengeRequired") == true) {
            return LoginOutcome.ChallengeRequired(true, requiredString(json, "challengeId"), requiredPositiveInt(json, "expiresIn"))
        }
        return authenticated(json)
    }

    fun completeTwoFactorLogin(origin: ServerOrigin, challengeId: String, code: String): LoginOutcome.Authenticated {
        val (status, json) = post(origin.twoFactorUrl(), JSONObject().put("challengeId", challengeId).put("code", code))
        if (status != 200 || json.has("challengeRequired") || json.has("enrollmentRequired")) {
            throw IOException("Unexpected authentication response")
        }
        return authenticated(json)
    }

    /** Returns display-only metadata rows; encrypted fields never cross this boundary. */
    fun listSyncObjects(origin: ServerOrigin, token: String): List<ReadOnlyFileRow> {
        require(token.matches(BEARER_TOKEN))
        val connection = openSyncConnection(origin.syncListUrl())
        try {
            connection.requestMethod = "GET"
            connection.instanceFollowRedirects = false
            connection.useCaches = false
            connection.connectTimeout = 10_000
            connection.readTimeout = 10_000
            connection.setRequestProperty("Authorization", "Bearer $token")
            connection.setRequestProperty("Accept", "application/json")
            connection.setRequestProperty("Accept-Encoding", "identity")
            connection.setRequestProperty("Cache-Control", "no-store")

            val status = connection.responseCode
            if (status != 200) throw RootArkApiException(status)
            val contentType = connection.contentType?.substringBefore(';')?.trim()
            if (!"application/json".equals(contentType, ignoreCase = true) ||
                (connection.contentEncoding != null && !connection.contentEncoding.equals("identity", ignoreCase = true))) {
                throw SyncListingValidationException("Invalid sync listing response")
            }
            if (connection.contentLengthLong > ReadOnlyFileListPolicy.MAX_RESPONSE_BYTES) {
                throw SyncListingLimitException("Sync listing exceeds limit")
            }
            val body = connection.inputStream.use(::readBoundedListingBody)
            return projectList(parseListingJson(body))
        } finally {
            connection.disconnect()
        }
    }

    private fun readBoundedListingBody(input: java.io.InputStream): ByteArray {
        val startedNanos = monotonicNanos()
        fun checkDeadline() {
            if (monotonicNanos() - startedNanos >= MAX_SYNC_LIST_BODY_DURATION_NANOS) {
                throw SyncListingLimitException("Sync listing read deadline exceeded")
            }
        }
        val output = ByteArrayOutputStream()
        val buffer = ByteArray(4096)
        var total = 0
        while (true) {
            checkDeadline()
            val count = input.read(buffer)
            checkDeadline()
            if (count < 0) break
            if (count > ReadOnlyFileListPolicy.MAX_RESPONSE_BYTES - total) {
                throw SyncListingLimitException("Sync listing exceeds limit")
            }
            output.write(buffer, 0, count)
            total += count
        }
        return output.toByteArray()
    }

    private fun parseListingJson(body: ByteArray): JSONObject {
        val source = try {
            StandardCharsets.UTF_8.newDecoder()
                .onMalformedInput(CodingErrorAction.REPORT)
                .onUnmappableCharacter(CodingErrorAction.REPORT)
                .decode(ByteBuffer.wrap(body)).toString()
        } catch (e: CharacterCodingException) {
            throw SyncListingValidationException("Malformed UTF-8 in sync listing", e)
        }
        try {
            StrictRfc8259Json.validate(source)
            val tokener = JSONTokener(source)
            val value = tokener.nextValue()
            if (value !is JSONObject || tokener.nextClean() != '\u0000') {
                throw SyncListingValidationException("Invalid sync listing")
            }
            return value
        } catch (e: SyncListingException) {
            throw e
        } catch (e: Exception) {
            throw SyncListingValidationException("Malformed JSON in sync listing", e)
        }
    }

    internal fun projectList(response: JSONObject): List<ReadOnlyFileRow> {
        val objects = response.optJSONArray("objects") ?: throw SyncListingValidationException("Invalid sync listing")
        if (objects.length() > ReadOnlyFileListPolicy.MAX_ENTRIES) {
            throw SyncListingLimitException("Sync listing exceeds maximum entry limit")
        }
        val version = parseProtocolVersion(response.opt("protocolVersion"))
            ?: throw SyncListingValidationException("Invalid sync listing")
        try {
            ReadOnlyFileListPolicy.checkEnvelope(version, objects.length())
            return (0 until objects.length()).map { index ->
                val record = objects.optJSONObject(index) ?: throw SyncListingValidationException("Invalid sync listing")
                val metadata = record.optJSONObject("metadata") ?: throw SyncListingValidationException("Invalid sync listing")
                val deleted = record.opt("tombstone") as? Boolean ?: throw SyncListingValidationException("Invalid sync listing")
                val recordVersion = parseProtocolVersion(record.opt("protocolVersion"))
                    ?: throw SyncListingValidationException("Invalid sync listing")
                val revision = record.optJSONObject("revision") ?: throw SyncListingValidationException("Invalid sync listing")
                if (parseNonNegativeLong(revision.opt("counter")) == null ||
                    requiredListingString(revision, "deviceId").length > 256) {
                    throw SyncListingValidationException("Invalid sync listing")
                }
                ReadOnlyFileListPolicy.project(
                    protocolVersion = recordVersion,
                    objectId = requiredListingString(record, "objectId"),
                    operation = requiredListingString(record, "operation"),
                    tombstone = deleted,
                    name = optionalString(metadata, "name"),
                    path = optionalString(metadata, "path"),
                    size = optionalLong(metadata, "size"),
                    contentType = optionalString(metadata, "contentType"),
                )
            }
        } catch (e: SyncListingException) {
            throw e
        } catch (e: IllegalArgumentException) {
            throw SyncListingValidationException("Invalid sync listing", e)
        }
    }

    internal fun parseProtocolVersion(value: Any?): Int? = when (value) {
        is Int -> value
        is Short -> value.toInt()
        is Byte -> value.toInt()
        is Long -> if (value in Int.MIN_VALUE..Int.MAX_VALUE) value.toInt() else null
        is BigInteger -> try { value.intValueExact() } catch (_: ArithmeticException) { null }
        is BigDecimal -> exactBigDecimalInt(value)
        is Double, is Float -> null
        else -> null
    }

    internal fun parseNonNegativeLong(value: Any?): Long? = when (value) {
        is Int -> value.toLong().takeIf { it >= 0L }
        is Long -> value.takeIf { it >= 0L }
        is Short -> value.toLong().takeIf { it >= 0L }
        is Byte -> value.toLong().takeIf { it >= 0L }
        is BigInteger -> try { value.longValueExact().takeIf { it >= 0L } } catch (_: ArithmeticException) { null }
        is BigDecimal -> exactBigDecimalLong(value)?.takeIf { it >= 0L }
        is Double, is Float -> null
        else -> null
    }

    private fun optionalString(json: JSONObject, key: String): String? {
        val value = json.opt(key)
        if (value == null || value == JSONObject.NULL) return null
        return value as? String ?: throw SyncListingValidationException("Invalid sync listing")
    }

    private fun optionalLong(json: JSONObject, key: String): Long? {
        val value = json.opt(key)
        if (value == null || value == JSONObject.NULL) return null
        return when (value) {
            is Int -> value.toLong()
            is Long -> value
            is Short -> value.toLong()
            is Byte -> value.toLong()
            is BigInteger -> try { value.longValueExact() } catch (_: ArithmeticException) {
                throw SyncListingValidationException("Invalid sync listing")
            }
            is BigDecimal -> exactBigDecimalLong(value)
                ?: throw SyncListingValidationException("Invalid sync listing")
            else -> throw SyncListingValidationException("Invalid sync listing")
        }
    }

    private fun exactBigDecimalInt(value: BigDecimal): Int? =
        exactBigDecimalLong(value)?.takeIf { it in Int.MIN_VALUE..Int.MAX_VALUE }?.toInt()

    private fun exactBigDecimalLong(value: BigDecimal): Long? {
        if (value.signum() == 0) return 0L
        if (value.scale() !in -19..64) return null
        val integerDigits = value.precision().toLong() - value.scale().toLong()
        if (integerDigits !in 1L..19L) return null
        return try { value.longValueExact() } catch (_: ArithmeticException) { null }
    }

    private fun requiredListingString(json: JSONObject, name: String): String =
        (json.opt(name) as? String)?.takeIf { it.isNotBlank() }
            ?: throw SyncListingValidationException("Invalid sync listing")

    private fun authenticated(json: JSONObject): LoginOutcome.Authenticated {
        val rawPermissions = json.optJSONObject("permissions") ?: throw IOException("Unexpected authentication response")
        val permissions = mutableMapOf<String, Boolean>()
        val keys = rawPermissions.keys()
        while (keys.hasNext()) {
            val key = keys.next()
            permissions[key] = rawPermissions.opt(key) as? Boolean ?: throw IOException("Unexpected authentication response")
        }
        return LoginOutcome.Authenticated(
            requiredString(json, "token"), requiredString(json, "username"), requiredString(json, "role"), permissions
        )
    }

    private fun requiredString(json: JSONObject, name: String): String =
        (json.opt(name) as? String)?.takeIf { it.isNotBlank() } ?: throw IOException("Unexpected authentication response")

    private fun requiredPositiveInt(json: JSONObject, name: String): Int =
        (json.opt(name) as? Int)?.takeIf { it > 0 } ?: throw IOException("Unexpected authentication response")

    private fun post(url: java.net.URL, body: JSONObject): Pair<Int, JSONObject> {
        val connection = url.openConnection() as HttpURLConnection
        try {
            connection.requestMethod = "POST"
            connection.instanceFollowRedirects = false
            connection.useCaches = false
            connection.connectTimeout = 10_000
            connection.readTimeout = 10_000
            connection.setRequestProperty("Content-Type", "application/json; charset=utf-8")
            connection.setRequestProperty("Accept", "application/json")
            connection.setRequestProperty("Cache-Control", "no-store")
            connection.doOutput = true
            connection.outputStream.use { it.write(body.toString().toByteArray(StandardCharsets.UTF_8)) }
            val status = connection.responseCode
            if (status != 200 && status != 403) throw RootArkApiException(status)
            val stream = (if (status == 200) connection.inputStream else connection.errorStream)
                ?: throw IOException("Missing authentication response")
            val json = stream.use { input ->
                val output = ByteArrayOutputStream()
                val chunk = ByteArray(4096)
                var total = 0
                while (true) {
                    val count = input.read(chunk)
                    if (count < 0) break
                    total += count
                    if (total > 16 * 1024) throw IOException("Authentication response exceeds limit")
                    output.write(chunk, 0, count)
                }
                JSONObject(String(output.toByteArray(), StandardCharsets.UTF_8))
            }
            return status to json
        } finally {
            connection.disconnect()
        }
    }
}
