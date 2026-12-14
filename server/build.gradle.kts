// Vault verifier: checks key attestation + Play Integrity for the Secure Vault app and returns a
// signed verdict. Separate from the Android build on purpose (own Kotlin version, runs on Cloud Run).
plugins {
    kotlin("jvm") version "2.5.0"
    kotlin("plugin.serialization") version "2.5.0"
    application
}

group = "com.securevault"
version = "1.0.0"

kotlin { jvmToolchain(21) }

application { mainClass.set("com.securevault.verifier.MainKt") }

val ktor = "3.6.2"
dependencies {
    implementation("io.ktor:ktor-server-core:$ktor")
    implementation("io.ktor:ktor-server-cio:$ktor")
    implementation("io.ktor:ktor-server-content-negotiation:$ktor")
    implementation("io.ktor:ktor-server-status-pages:$ktor")
    implementation("io.ktor:ktor-server-call-logging:$ktor")
    implementation("io.ktor:ktor-server-rate-limit:$ktor")
    implementation("io.ktor:ktor-serialization-kotlinx-json:$ktor")
    implementation("org.jetbrains.kotlinx:kotlinx-serialization-json:1.13.0")
    implementation("org.bouncycastle:bcpkix-jdk18on:1.87") // ASN.1 parsing of the attestation extension
    implementation("com.google.auth:google-auth-library-oauth2-http:1.59.0") // Play Integrity decode
    implementation("ch.qos.logback:logback-classic:1.6.8")

    testImplementation(kotlin("test"))
    testImplementation("io.ktor:ktor-server-test-host:$ktor")
}

tasks.test { useJUnitPlatform() }
