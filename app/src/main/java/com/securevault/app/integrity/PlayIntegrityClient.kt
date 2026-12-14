package com.securevault.app.integrity

import android.content.Context
import com.google.android.gms.tasks.Task
import com.google.android.play.core.integrity.IntegrityManagerFactory
import com.google.android.play.core.integrity.StandardIntegrityException
import com.google.android.play.core.integrity.StandardIntegrityManager.PrepareIntegrityTokenRequest
import com.google.android.play.core.integrity.StandardIntegrityManager.StandardIntegrityTokenRequest
import com.securevault.app.BuildConfig
import kotlinx.coroutines.suspendCancellableCoroutine
import kotlinx.coroutines.withTimeout
import kotlin.coroutines.resume
import kotlin.coroutines.resumeWithException

/**
 * Google Play Integrity (standard request). Both builds: the website build only gets the device verdict
 * (Play can't vouch for a copy it didn't install), capped at 10,000 checks a day.
 */
object PlayIntegrityClient {
    /** A token bound to [requestHash], or null and the reason. Never throws. */
    suspend fun token(ctx: Context, requestHash: String): Pair<String?, String?> {
        val project = BuildConfig.PLAY_CLOUD_PROJECT
        if (project == 0L) return null to "not set up"
        return try {
            withTimeout(30_000) {
                val manager = IntegrityManagerFactory.createStandard(ctx.applicationContext)
                val provider = manager.prepareIntegrityToken(
                    PrepareIntegrityTokenRequest.builder().setCloudProjectNumber(project).build(),
                ).await()
                val token = provider.request(StandardIntegrityTokenRequest.builder().setRequestHash(requestHash).build()).await()
                token.token() to null
            }
        } catch (e: StandardIntegrityException) {
            null to "error ${e.errorCode}"
        } catch (e: Exception) {
            null to (e.javaClass.simpleName)
        }
    }

    private suspend fun <T> Task<T>.await(): T = suspendCancellableCoroutine { c ->
        addOnSuccessListener { c.resume(it) }
        addOnFailureListener { c.resumeWithException(it) }
    }
}
