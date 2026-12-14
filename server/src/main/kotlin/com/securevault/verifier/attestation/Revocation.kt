package com.securevault.verifier.attestation

import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.slf4j.LoggerFactory
import java.net.URI
import java.net.http.HttpClient
import java.net.http.HttpRequest
import java.net.http.HttpResponse
import java.time.Duration

/** Google's list of revoked attestation keys and intermediates. */
interface RevocationSource {
    /** Status ("REVOKED", "SUSPENDED") of a certificate serial in lowercase hex, or null if it isn't listed. */
    fun statusOf(serialHex: String): String?

    /** False while the list has never been loaded: the verifier then warns instead of trusting blindly. */
    val available: Boolean
}

/** Fixed list, for tests. */
class StaticRevocationList(private val entries: Map<String, String>, override val available: Boolean = true) :
    RevocationSource {
    override fun statusOf(serialHex: String) = entries[serialHex.lowercase()]
}

/**
 * Downloads https://android.googleapis.com/attestation/status and keeps it for [ttl]. If a refresh fails,
 * the last good copy is kept. Format: {"entries": {"<serial hex>": {"status": "REVOKED", "reason": "..."}}}
 */
class GoogleRevocationList(
    private val url: String = "https://android.googleapis.com/attestation/status",
    private val ttl: Duration = Duration.ofHours(1),
    private val fetch: (String) -> String = ::httpGet,
) : RevocationSource {
    private val log = LoggerFactory.getLogger(GoogleRevocationList::class.java)

    @Volatile private var entries: Map<String, String>? = null
    @Volatile private var loadedAt = 0L

    override val available: Boolean get() = current() != null

    override fun statusOf(serialHex: String): String? = current()?.get(serialHex.lowercase())

    private fun current(): Map<String, String>? {
        val now = System.currentTimeMillis()
        if (entries == null || now - loadedAt > ttl.toMillis()) {
            synchronized(this) {
                if (entries == null || now - loadedAt > ttl.toMillis()) {
                    try {
                        entries = parse(fetch(url))
                        loadedAt = now
                    } catch (e: Exception) {
                        log.warn("Could not refresh the attestation revocation list: {}", e.toString())
                        if (entries != null) loadedAt = now - ttl.toMillis() + 60_000 // retry in a minute
                    }
                }
            }
        }
        return entries
    }

    companion object {
        fun parse(json: String): Map<String, String> {
            val root = Json.parseToJsonElement(json).jsonObject
            val list = root["entries"] as? JsonObject ?: return emptyMap()
            return list.mapNotNull { (serial, v) ->
                val status = (v as? JsonObject)?.get("status")?.jsonPrimitive?.content ?: return@mapNotNull null
                serial.lowercase().trimStart('0').ifEmpty { "0" } to status
            }.toMap()
        }

        private val client = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(10)).build()

        fun httpGet(url: String): String {
            val req = HttpRequest.newBuilder(URI(url)).timeout(Duration.ofSeconds(15)).GET().build()
            val res = client.send(req, HttpResponse.BodyHandlers.ofString())
            check(res.statusCode() == 200) { "HTTP ${res.statusCode()}" }
            return res.body()
        }
    }
}
