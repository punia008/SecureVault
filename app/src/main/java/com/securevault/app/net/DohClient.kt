package com.securevault.app.net

import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import java.io.IOException
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.net.UnknownHostException
import java.util.concurrent.TimeUnit
import javax.net.SocketFactory

/** An encrypted DNS (DNS-over-HTTPS, RFC 8484) server. [bootstrap] IPs avoid a DNS lookup for the server itself. */
data class DohServer(
    val id: String,
    val title: String,
    val host: String,
    val path: String,
    val bootstrap: List<String>,
    val description: String,
    /** True if the server itself blocks ads. Not offered in the Play build. */
    val blocksAds: Boolean = false,
)

object DohServers {
    val QUAD9 = DohServer(
        "quad9", "Quad9", "dns.quad9.net", "/dns-query", listOf("9.9.9.9", "149.112.112.112"),
        "Blocks malware and phishing sites. Swiss non-profit, no personal data kept.",
    )
    val CLOUDFLARE_SECURITY = DohServer(
        "cf-security", "Cloudflare for Families (security)", "security.cloudflare-dns.com", "/dns-query",
        listOf("1.1.1.2", "1.0.0.2"), "Blocks malware. Very fast.",
    )
    val CLOUDFLARE_FAMILY = DohServer(
        "cf-family", "Cloudflare for Families (security + adult)", "family.cloudflare-dns.com", "/dns-query",
        listOf("1.1.1.3", "1.0.0.3"), "Blocks malware and adult content.",
    )
    val ADGUARD = DohServer(
        "adguard", "AdGuard DNS", "dns.adguard-dns.com", "/dns-query", listOf("94.140.14.14", "94.140.15.15"),
        "Blocks ads, trackers and phishing on the server too.", blocksAds = true,
    )

    private val ALL = listOf(QUAD9, CLOUDFLARE_SECURITY, CLOUDFLARE_FAMILY, ADGUARD)

    fun available(adBlocking: Boolean) = if (adBlocking) ALL else ALL.filter { !it.blocksAds }

    fun default(adBlocking: Boolean) = if (adBlocking) ADGUARD else QUAD9

    fun byId(id: String?, adBlocking: Boolean) = available(adBlocking).firstOrNull { it.id == id } ?: default(adBlocking)
}

/**
 * DNS-over-HTTPS client on OkHttp (HTTP/2; Quad9 refuses HTTP/1.1 with "505").
 * Every socket is protected, so DNS for the tunnel never goes back into the tunnel, and the
 * server's name is resolved from its fixed [DohServer.bootstrap] addresses, never from DNS.
 * Certificates and the host name are checked by OkHttp and Android's normal TLS stack.
 */
class DohClient(
    private val server: DohServer,
    protector: Protector,
    timeoutMs: Long = 5_000,
) {
    private val client = OkHttpClient.Builder()
        .socketFactory(ProtectedSocketFactory(protector))
        .dns(object : okhttp3.Dns {
            override fun lookup(hostname: String): List<InetAddress> {
                if (!hostname.equals(server.host, ignoreCase = true)) throw UnknownHostException(hostname)
                return server.bootstrap.map { InetAddress.getByName(it) } // IP literals: no lookup
            }
        })
        .connectTimeout(timeoutMs, TimeUnit.MILLISECONDS)
        .readTimeout(timeoutMs, TimeUnit.MILLISECONDS)
        .writeTimeout(timeoutMs, TimeUnit.MILLISECONDS)
        .callTimeout(timeoutMs * 2, TimeUnit.MILLISECONDS)
        .followRedirects(false)
        .followSslRedirects(false)
        .build()

    private val url = "https://${server.host}${server.path}"

    @Throws(IOException::class)
    fun query(message: ByteArray): ByteArray {
        val request = Request.Builder()
            .url(url)
            .header("Accept", DNS_MESSAGE)
            .post(message.toRequestBody(DNS_MESSAGE.toMediaType()))
            .build()
        client.newCall(request).execute().use { r ->
            if (r.code != 200) throw IOException("DoH server answered HTTP ${r.code}")
            val body = r.body.bytes()
            if (body.size > 65_535) throw IOException("answer too big")
            return body
        }
    }

    fun shutdown() {
        client.dispatcher.executorService.shutdown()
        client.connectionPool.evictAll()
    }

    private companion object {
        const val DNS_MESSAGE = "application/dns-message"
    }
}

/** Hands OkHttp sockets that are already protected from the tunnel. */
private class ProtectedSocketFactory(private val protector: Protector) : SocketFactory() {
    override fun createSocket(): Socket {
        val s = Socket()
        s.tcpNoDelay = true // also makes Java create the file descriptor, which protect() needs
        if (!protector.protect(s)) {
            s.close()
            throw IOException("could not protect the DNS socket")
        }
        return s
    }

    override fun createSocket(host: String, port: Int): Socket =
        createSocket().also { it.connect(InetSocketAddress(host, port)) }

    override fun createSocket(host: String, port: Int, localHost: InetAddress, localPort: Int): Socket =
        createSocket().also {
            it.bind(InetSocketAddress(localHost, localPort))
            it.connect(InetSocketAddress(host, port))
        }

    override fun createSocket(host: InetAddress, port: Int): Socket =
        createSocket().also { it.connect(InetSocketAddress(host, port)) }

    override fun createSocket(address: InetAddress, port: Int, localAddress: InetAddress, localPort: Int): Socket =
        createSocket().also {
            it.bind(InetSocketAddress(localAddress, localPort))
            it.connect(InetSocketAddress(address, port))
        }
}
