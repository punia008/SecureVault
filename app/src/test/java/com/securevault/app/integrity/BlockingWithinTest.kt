package com.securevault.app.integrity

import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit

/**
 * The device check's key request can wait forever when the phone is still fetching its keys from
 * Google (Remote Key Provisioning). These tests prove the check stops waiting on time even though the
 * blocking call itself ignores cancellation.
 */
class BlockingWithinTest {

    @Test
    fun aCallThatNeverAnswersIsAbandonedOnTime() = runBlocking {
        val release = CountDownLatch(1)
        val t0 = System.nanoTime()
        // Like the keystore: blocks a thread and doesn't react to coroutine cancellation.
        val result = DeviceCheck.blockingWithin(200) { release.await(3, TimeUnit.SECONDS); "too late" }
        val ms = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - t0)
        release.countDown() // let the stuck thread finish
        assertNull(result)
        assertTrue("gave up after $ms ms, expected about 200", ms in 150..2_000)
    }

    @Test
    fun aQuickAnswerIsReturned() = runBlocking {
        assertEquals(listOf("cert1", "cert2"), DeviceCheck.blockingWithin(5_000) { listOf("cert1", "cert2") })
    }

    @Test(expected = IllegalStateException::class)
    fun anErrorInTimeIsPassedOn(): Unit = runBlocking {
        DeviceCheck.blockingWithin(5_000) { throw IllegalStateException("no attestation key") }
    }

    @Test
    fun aLateErrorAfterGivingUpDoesNotCrash() = runBlocking {
        val release = CountDownLatch(1)
        val done = CountDownLatch(1)
        val result = DeviceCheck.blockingWithin(100) {
            try { release.await(3, TimeUnit.SECONDS); throw IllegalStateException("keystore failed later") } finally { done.countDown() }
        }
        assertNull(result)
        release.countDown()
        assertTrue("the stuck call finished on its own", done.await(5, TimeUnit.SECONDS))
    }
}
