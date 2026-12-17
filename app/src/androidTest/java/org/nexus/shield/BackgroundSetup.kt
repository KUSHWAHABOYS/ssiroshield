package org.nexus.shield

import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.nexus.shield.domain.engine.firewall.FirewallRepository
import org.nexus.shield.service.vpn.NexusDnsVpnService

/** Leaves the firewall on, so device-test.sh can check that it comes back by itself. */
@RunWith(AndroidJUnit4::class)
class BackgroundSetup {
    @Test
    fun leaveFirewallOn() {
        NexusDnsVpnService.start(InstrumentationRegistry.getInstrumentation().targetContext)
        Thread.sleep(5000)
        assertTrue(FirewallRepository.keepOn)
    }
}
