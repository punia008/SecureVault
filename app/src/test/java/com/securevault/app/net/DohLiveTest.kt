package com.securevault.app.net

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeTrue
import org.junit.Test
import java.net.DatagramSocket
import java.net.Socket

/**
 * Talks to the real DNS-over-HTTPS servers. Skipped unless DOH_LIVE=1, so normal test runs
 * (and CI) don't need the internet:  DOH_LIVE=1 ./gradlew testFullDebugUnitTest
 */
class DohLiveTest {
    private val noProtect = object : Protector {
        override fun protect(s: Socket) = true
        override fun protect(s: DatagramSocket) = true
    }

    @Test fun everyServerAnswers() {
        assumeTrue(System.getenv("DOH_LIVE") == "1")
        for (server in DohServers.available(adBlocking = true)) {
            val client = DohClient(server, noProtect, timeoutMs = 10_000)
            val answer = client.query(Dns.buildQuery(0, "example.com", Dns.TYPE_A))
            assertEquals(server.id, "example.com", Dns.responseQuestionName(answer))
            assertEquals(server.id, Dns.RCODE_OK, Dns.rcode(answer))
            assertTrue(server.id, (Dns.minAnswerTtl(answer) ?: 0) > 0)
            client.shutdown()
        }
    }
}
