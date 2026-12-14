package com.securevault.verifier

import com.securevault.verifier.attestation.AppPolicy
import com.securevault.verifier.attestation.AttestationVerifier
import com.securevault.verifier.attestation.GoogleRevocationList
import com.securevault.verifier.attestation.TrustedRoots
import com.securevault.verifier.playintegrity.GoogleIntegrityDecoder
import com.securevault.verifier.playintegrity.PlayIntegrityEvaluator
import com.securevault.verifier.playintegrity.PlayPolicy
import io.ktor.http.ContentType
import io.ktor.http.HttpStatusCode
import io.ktor.serialization.kotlinx.json.json
import io.ktor.server.application.Application
import io.ktor.server.application.install
import io.ktor.server.cio.CIO
import io.ktor.server.engine.embeddedServer
import io.ktor.server.plugins.calllogging.CallLogging
import io.ktor.server.plugins.contentnegotiation.ContentNegotiation
import io.ktor.server.plugins.ratelimit.RateLimit
import io.ktor.server.plugins.ratelimit.RateLimitName
import io.ktor.server.plugins.ratelimit.rateLimit
import io.ktor.server.plugins.statuspages.StatusPages
import io.ktor.server.request.contentLength
import io.ktor.server.request.header
import io.ktor.server.request.receiveChannel
import io.ktor.server.response.respond
import io.ktor.server.response.respondText
import io.ktor.server.routing.get
import io.ktor.server.routing.post
import io.ktor.server.routing.routing
import io.ktor.utils.io.readRemaining
import kotlinx.io.readByteArray
import kotlinx.serialization.Serializable
import kotlinx.serialization.SerializationException
import org.slf4j.LoggerFactory
import org.slf4j.event.Level
import kotlin.time.Duration.Companion.minutes

private val log = LoggerFactory.getLogger("com.securevault.verifier")

fun main(args: Array<String>) {
    if (args.firstOrNull() == "keygen") return keygen()
    val config = Config.fromEnv()
    if (config.signerIsTemporary) log.warn("SIGNING_KEY not set: using a temporary key. Verdicts won't verify after a restart.")
    if (config.allowedSignatures.isEmpty()) log.warn("ALLOWED_SIGNATURES not set: app signatures are not checked.")
    log.info("Verdict public key (put it in the app): {}", config.signer.publicKeyBase64)
    embeddedServer(CIO, port = config.port, host = "0.0.0.0") { verifierModule(buildService(config)) }.start(wait = true)
}

/** Prints a new verdict key pair and challenge key, as env lines (store them in Secret Manager). */
private fun keygen() {
    val s = Signer.generate()
    val challenge = ByteArray(32).also(java.security.SecureRandom()::nextBytes)
    println("SIGNING_KEY=${s.privateKeyBase64}")
    println("SIGNING_PUBLIC_KEY=${s.publicKeyBase64}")
    println("CHALLENGE_KEY=${java.util.Base64.getEncoder().encodeToString(challenge)}")
}

fun buildService(config: Config): VerifyService {
    var roots = TrustedRoots.google()
    config.extraRootsPem?.let {
        log.warn("EXTRA_ROOTS_PEM is set: trusting extra attestation roots. Never do this in production.")
        roots = roots.withTestRoots(TrustedRoots.fromPem(it).certificates)
    }
    val attestation = AttestationVerifier(
        roots, GoogleRevocationList(), AppPolicy(config.allowedPackages, config.allowedSignatures),
    )
    val play = config.playIntegrity
    return VerifyService(
        Challenges(config.challengeKey),
        attestation,
        if (play) GoogleIntegrityDecoder() else null,
        if (play) PlayIntegrityEvaluator(PlayPolicy(config.playPackages, config.allowedSignatures)) else null,
        config.signer,
    )
}

@Serializable
data class ErrorResponse(val error: String)

const val MAX_BODY = 64 * 1024

fun Application.verifierModule(service: VerifyService, requestsPerMinute: Int = 60) {
    install(ContentNegotiation) { json(VerifyService.json) }
    install(CallLogging) { level = Level.INFO }
    install(StatusPages) {
        exception<SerializationException> { call, _ -> call.respond(HttpStatusCode.BadRequest, ErrorResponse("bad request")) }
        exception<IllegalArgumentException> { call, _ -> call.respond(HttpStatusCode.BadRequest, ErrorResponse("bad request")) }
        exception<Throwable> { call, e ->
            log.error("request failed", e)
            call.respond(HttpStatusCode.InternalServerError, ErrorResponse("server error"))
        }
    }
    install(RateLimit) {
        register(RateLimitName("api")) {
            rateLimiter(limit = requestsPerMinute, refillPeriod = 1.minutes)
            // Google's front end appends the caller's address to X-Forwarded-For, so the last entry is the
            // one a caller can't fake. This only slows down abuse; the checks themselves don't rely on it.
            requestKey { call -> call.request.header("X-Forwarded-For")?.substringAfterLast(',')?.trim() ?: "local" }
        }
    }
    routing {
        get("/healthz") { call.respondText("ok", ContentType.Text.Plain) }
        rateLimit(RateLimitName("api")) {
            post("/v1/challenge") { call.respond(service.newChallenge()) }
            post("/v1/verify") {
                val length = call.request.contentLength()
                if (length != null && length > MAX_BODY) {
                    return@post call.respond(HttpStatusCode.PayloadTooLarge, ErrorResponse("too large"))
                }
                val body = call.receiveChannel().readRemaining(MAX_BODY + 1L).readByteArray()
                if (body.size > MAX_BODY) return@post call.respond(HttpStatusCode.PayloadTooLarge, ErrorResponse("too large"))
                val req = VerifyService.json.decodeFromString(VerifyRequest.serializer(), body.decodeToString())
                val res = service.verify(req)
                    ?: return@post call.respond(HttpStatusCode.Conflict, ErrorResponse("challenge expired or used"))
                call.respond(res)
            }
        }
    }
}
