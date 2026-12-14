package com.securevault.app.net

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class FirewallTest {
    private fun ip(s: String) = Packets.ip(s)

    @Test fun homeNetworkAddresses() {
        listOf(
            "10.0.0.1", "10.255.255.254", "172.16.0.1", "172.31.255.1", "192.168.1.1", "192.168.0.100",
            "169.254.10.10", "224.0.0.251", "239.255.255.250", "255.255.255.255", "0.0.0.0",
        ).forEach { assertTrue("$it is local", Firewall.isLocalNetwork(ip(it))) }
    }

    @Test fun internetAddresses() {
        listOf("8.8.8.8", "1.1.1.1", "172.15.0.1", "172.32.0.1", "192.169.0.1", "100.64.0.1", "93.184.216.34", "223.255.255.255")
            .forEach { assertFalse("$it is internet", Firewall.isLocalNetwork(ip(it))) }
    }

    @Test fun modes() {
        val router = ip("192.168.1.1")
        val web = ip("93.184.216.34")
        assertTrue(Firewall.allows(FirewallMode.NORMAL, router))
        assertTrue(Firewall.allows(FirewallMode.NORMAL, web))
        assertFalse(Firewall.allows(FirewallMode.NO_LAN, router))
        assertTrue(Firewall.allows(FirewallMode.NO_LAN, web))
        assertFalse(Firewall.allows(FirewallMode.NO_INTERNET, router))
        assertFalse(Firewall.allows(FirewallMode.NO_INTERNET, web))
    }

    @Test fun unknownOwnersAndAppsWithoutRulesAreAllowed() {
        val rules = mapOf(10123 to FirewallMode.NO_INTERNET)
        val web = ip("1.1.1.1")
        assertFalse(Firewall.allows(rules, 10123, web))
        assertTrue(Firewall.allows(rules, 10124, web))
        assertTrue("Android couldn't say who owns it", Firewall.allows(rules, -1, web))
    }

    @Test fun dnsFollowsOnlyTheNoInternetRule() {
        assertTrue(Firewall.allowsDns(FirewallMode.NORMAL))
        assertTrue("the Shield answers DNS itself, so no-home-network apps keep it", Firewall.allowsDns(FirewallMode.NO_LAN))
        assertFalse(Firewall.allowsDns(FirewallMode.NO_INTERNET))
        assertTrue(Firewall.allowsDns(mapOf(5 to FirewallMode.NO_INTERNET), -1))
    }

    @Test fun savedNamesSurviveAndBadOnesMeanNormal() {
        assertEquals(FirewallMode.NO_LAN, FirewallMode.parse("NO_LAN"))
        assertEquals(FirewallMode.NORMAL, FirewallMode.parse(null))
        assertEquals(FirewallMode.NORMAL, FirewallMode.parse("SOMETHING_OLD"))
    }
}
