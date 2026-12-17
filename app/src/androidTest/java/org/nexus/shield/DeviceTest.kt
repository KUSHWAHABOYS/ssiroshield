package org.nexus.shield

import android.content.Intent
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import androidx.test.uiautomator.By
import androidx.test.uiautomator.StaleObjectException
import androidx.test.uiautomator.UiDevice
import androidx.test.uiautomator.Until
import org.junit.Assert.*
import org.junit.Test
import org.junit.runner.RunWith
import org.nexus.shield.core.Protection
import org.nexus.shield.core.model.ThreatLevel
import org.nexus.shield.domain.engine.firewall.FirewallRepository
import org.nexus.shield.service.vpn.NexusDnsVpnService
import java.io.File
import java.net.InetAddress
import java.net.UnknownHostException

/** Runs on an emulator: the real model, the real firewall, and a walk through every screen. */
@RunWith(AndroidJUnit4::class)
class DeviceTest {

    private val context = InstrumentationRegistry.getInstrumentation().targetContext
    private val device = UiDevice.getInstance(InstrumentationRegistry.getInstrumentation())

    private fun shot(name: String) {
        Thread.sleep(1200)
        val dir = File(context.getExternalFilesDir(null), "shots").apply { mkdirs() }
        device.takeScreenshot(File(dir, "$name.png"))
    }

    private fun tap(text: String) {
        val target = By.text(text)
        repeat(12) { attempt ->
            device.waitForIdle()
            Thread.sleep(500)
            // Compose updates can leave an old copy of the screen in this cache
            InstrumentationRegistry.getInstrumentation().uiAutomation.clearCache()
            // Find again each time: a refreshed screen makes an earlier find useless
            val spot = try { device.findObject(target)?.visibleCenter } catch (redrawn: StaleObjectException) { null }
            if (spot != null && (attempt > 5 || spot.y < device.displayHeight * 0.85)) {
                device.click(spot.x, spot.y)
                return
            }
            if (attempt % 2 == 1) device.swipe(
                device.displayWidth / 2, device.displayHeight * 7 / 10, device.displayWidth / 2, device.displayHeight * 4 / 10, 20
            )
        }
        shot("missing_$text".replace(Regex("[^A-Za-z_]"), "_"))
        fail("Not on screen: $text")
    }

    private fun open(intent: Intent = context.packageManager.getLaunchIntentForPackage(context.packageName)!!) {
        context.startActivity(intent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TASK))
        assertTrue(device.wait(Until.hasObject(By.pkg(context.packageName).depth(0)), 15000))
    }

    @Test
    fun engines() {
        assertTrue("AI model runs", Protection.ai.isReady)
        assertTrue(Protection.ai.scoreMessage("आज रात बिजली काट दी जाएगी, तुरंत कॉल करें")!! > 0.85f)
        assertTrue(Protection.ai.scoreMessage("कल की क्लास में सिंधु घाटी पढ़ेंगे")!! < 0.5f)
        assertTrue(Protection.threats.getFeedStatus().domainCount > 300_000)
        assertTrue(Protection.malware.size > 3000)
        assertTrue(Protection.threats.getFeedStatus().adCount > 50_000)
        assertNotNull(Protection.malware.byPackage("com.thetruth"))
        assertFalse(Protection.threats.isMalicious("docs.google.com"))
        // The same samples as the unit test, now with Android's own regex engine
        for (line in InstrumentationRegistry.getInstrumentation().context.assets.open("messages.tsv").bufferedReader().readLines()) {
            val (label, _, text) = line.split("\t", limit = 3)
            val level = Protection.messages.analyzeMessage(text).threatLevel
            assertEquals(text, label == "1", level == ThreatLevel.CRITICAL || level == ThreatLevel.HIGH)
        }
    }

    @Test
    fun screens() {
        open(); shot("01_home")
        tap("Link Scanner"); tap("Fake SBI"); shot("02_link")
        device.pressBack(); tap("Message Scanner"); tap("Fake KYC"); shot("03_message")
        device.pressBack(); tap("App & APK Scanner")
        device.wait(Until.hasObject(By.text("From an app store")), 5000); shot("04_apps")
        device.pressBack(); tap("Firewall"); shot("05_firewall")
        device.pressBack(); tap("Privacy Check"); shot("06_privacy")
        device.pressBack(); tap("FRAUD? CALL 1930"); shot("07_emergency")
        device.pressBack(); open()
        device.wait(Until.findObject(By.desc("Settings")), 5000).click(); shot("08_settings")
        assertTrue(device.hasObject(By.text("Working")))

        open(Intent(Intent.ACTION_SEND).setType("text/plain").setPackage(context.packageName)
            .putExtra(Intent.EXTRA_TEXT, "Aapka account band ho jayega 100% sure, turant KYC karein http://sbi-kyc.xyz/a%2Fb"))
        assertTrue("Shared text is checked", device.wait(Until.hasObject(By.text("Banking & KYC Fraud")), 8000))
        shot("09_shared")
        open(); device.wait(Until.findObject(By.desc("History")), 5000).click(); shot("11_history")
    }

    /** The workflow grants VPN consent first. */
    @Test
    fun firewallBlocksAndLetsOthersThrough() {
        open()
        FirewallRepository.addUserBlock("example.org")
        NexusDnsVpnService.start(context)
        val end = System.currentTimeMillis() + 15000
        while (!NexusDnsVpnService.isVpnRunning.value && System.currentTimeMillis() < end) Thread.sleep(200)
        shot("12_vpn")
        assertTrue("Firewall starts", NexusDnsVpnService.isVpnRunning.value)
        Thread.sleep(2000)
        try {
            // Internet must keep working: this failed in version 1.0
            assertTrue(InetAddress.getAllByName("example.com").isNotEmpty())
            assertTrue(InetAddress.getAllByName("www.google.com").isNotEmpty())
            try {
                InetAddress.getByName("www.example.org")
                fail("Blocked site was found")
            } catch (expected: UnknownHostException) { }
            // An ad server, and the public test site that Cloudflare Security blocks
            for (host in listOf("ad.doubleclick.net", "phishing.testcategory.com")) try {
                InetAddress.getByName(host)
                fail("$host was not blocked")
            } catch (expected: UnknownHostException) { }
            assertTrue(FirewallRepository.logs.value.toString(), FirewallRepository.logs.value.any { it.isBlocked && it.queriedDomain == "phishing.testcategory.com" && "Cloudflare" in it.reason })
            assertTrue(FirewallRepository.logs.value.any { it.isBlocked && it.queriedDomain == "www.example.org" })
            assertTrue(FirewallRepository.logs.value.any { !it.isBlocked && it.queriedDomain == "example.com" })
        } finally {
            FirewallRepository.removeUserBlock("example.org")
            NexusDnsVpnService.stop(context)
        }
        Thread.sleep(2000)
        assertFalse(NexusDnsVpnService.isVpnRunning.value)
        assertTrue(InetAddress.getAllByName("example.net").isNotEmpty())
    }
}
