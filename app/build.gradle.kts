import java.util.Properties

plugins {
    alias(libs.plugins.android.application)
    alias(libs.plugins.kotlin.compose)
}

fun prop(name: String): String = providers.gradleProperty(name).getOrElse("").trim()

// Release signing. The key never goes into git: put its details in keystore.properties (next to
// settings.gradle.kts, ignored by git), or in environment variables for CI. See docs/RELEASE.md.
//   storeFile=/path/to/securevault-release.jks   storePassword=...   keyAlias=...   keyPassword=...
val signing: Map<String, String> = run {
    val f = rootProject.file("keystore.properties")
    val p = Properties()
    if (f.isFile) f.inputStream().use { p.load(it) }
    fun v(key: String, env: String) = (p.getProperty(key) ?: System.getenv(env) ?: "").trim()
    mapOf(
        "storeFile" to v("storeFile", "SV_KEYSTORE_FILE"),
        "storePassword" to v("storePassword", "SV_KEYSTORE_PASSWORD"),
        "keyAlias" to v("keyAlias", "SV_KEY_ALIAS"),
        "keyPassword" to v("keyPassword", "SV_KEY_PASSWORD"),
    ).takeIf { m -> m.values.all { it.isNotEmpty() } } ?: emptyMap()
}

android {
    namespace = "com.securevault.app"
    compileSdk = 36

    defaultConfig {
        // Change this to your own package name before you publish.
        applicationId = "com.securevault.app"
        minSdk = 30 // getInstallSourceInfo and CrossProfileApps features need API 30
        targetSdk = 36
        versionCode = 4
        versionName = "1.4.0"

        // Device check server (server/ in this repo). Set in ~/.gradle/gradle.properties or with -P:
        //   verifierUrl=https://vault-verifier-xxxx.a.run.app   verifierPublicKey=<from the server log>
        //   playCloudProject=<Google Cloud project number linked in Play Console; 0 = no Play Integrity>
        // Empty = the device check is hidden.
        buildConfigField("String", "VERIFIER_URL", "\"${prop("verifierUrl")}\"")
        buildConfigField("String", "VERIFIER_PUBLIC_KEY", "\"${prop("verifierPublicKey")}\"")
        // Optional: certificate pins for a custom domain ("sha256/...,sha256/..."). *.run.app is pinned to Google's CAs.
        buildConfigField("String", "VERIFIER_PINS", "\"${prop("verifierPins")}\"")
        // Where "Report this AI answer" sends a report (Google Play asks for in-app reporting of AI answers).
        buildConfigField("String", "AI_REPORT_EMAIL", "\"${prop("aiReportEmail")}\"")
        buildConfigField("long", "PLAY_CLOUD_PROJECT", "${prop("playCloudProject").ifEmpty { "0" }}L")
    }

    // Two builds from one codebase (see the guide, "Distribution recommendation"):
    //  play = Google Play build: no APK installer, no ad-blocker wording.
    //  full = website build: APK-into-vault (REQUEST_INSTALL_PACKAGES) and ad blocking.
    flavorDimensions += "channel"
    productFlavors {
        create("play") {
            dimension = "channel"
            buildConfigField("boolean", "APK_INSTALL", "false")
            // Play bans apps that block other apps' ads: this build blocks malware and phishing only.
            buildConfigField("boolean", "AD_BLOCKING", "false")
        }
        create("full") {
            dimension = "channel"
            applicationIdSuffix = ".full"
            versionNameSuffix = "-full"
            buildConfigField("boolean", "APK_INSTALL", "true")
            buildConfigField("boolean", "AD_BLOCKING", "true")
        }
    }

    if (signing.isNotEmpty()) {
        signingConfigs {
            create("release") {
                storeFile = file(signing.getValue("storeFile"))
                storePassword = signing.getValue("storePassword")
                keyAlias = signing.getValue("keyAlias")
                keyPassword = signing.getValue("keyPassword")
            }
        }
    }

    buildTypes {
        release {
            // Without a key the release APK is built unsigned (fine for CI checks, can't be installed).
            if (signing.isNotEmpty()) signingConfig = signingConfigs.getByName("release")
            isMinifyEnabled = true
            isShrinkResources = true
            proguardFiles(getDefaultProguardFile("proguard-android-optimize.txt"), "proguard-rules.pro")
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    testOptions {
        unitTests {
            isIncludeAndroidResources = true // Robolectric screenshot tests need the app's resources
            // ./gradlew testFullDebugUnitTest -PrecordScreenshots saves PNGs to app/build/outputs/roborazzi
            val record = providers.gradleProperty("recordScreenshots").isPresent
            all {
                it.systemProperty("roborazzi.test.record", record.toString())
                if (!record) it.exclude("**/*ScreenshotTest*") // they download Android's runtime (~300 MB) on first run
            }
        }
    }
    buildFeatures {
        compose = true
        buildConfig = true
        aidl = true
    }
}

dependencies {
    implementation(libs.androidx.core.ktx)
    implementation(libs.androidx.activity.compose)
    implementation(platform(libs.androidx.compose.bom))
    implementation(libs.androidx.compose.ui)
    implementation(libs.androidx.compose.ui.tooling.preview)
    implementation(libs.androidx.compose.material3)
    implementation(libs.androidx.work.runtime.ktx)
    implementation(libs.kotlinx.coroutines.android)
    implementation(libs.okhttp)
    implementation(libs.play.integrity)
    implementation(libs.zxing.core) // reads QR codes from pictures (pixels from the sealed viewer)
    implementation(libs.play.code.scanner)
    implementation(libs.mlkit.genai.prompt) // Gemini Nano: explains a scam in plain words, on phones that have it
    debugImplementation(libs.androidx.compose.ui.tooling)
    testImplementation(libs.junit)
    testImplementation(libs.json) // org.json is part of Android, but not of plain JVM unit tests
    // Screenshot tests: render real screens on the computer (Robolectric), no phone needed.
    testImplementation(platform(libs.androidx.compose.bom))
    testImplementation(libs.androidx.compose.ui.test.junit4)
    testImplementation(libs.robolectric)
    testImplementation(libs.roborazzi)
    testImplementation(libs.roborazzi.compose)
    debugImplementation(libs.androidx.compose.ui.test.manifest)
}
