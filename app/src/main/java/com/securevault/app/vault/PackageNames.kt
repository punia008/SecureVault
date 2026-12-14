package com.securevault.app.vault

/**
 * Checks package names that arrive from outside the vault (any personal-side app can send an
 * add-to-vault request). Pure Kotlin, so it is unit-tested on the JVM.
 */
object PackageNames {
    /** Android's rule: two or more parts split by dots, each starting with a letter. Max 255 chars. */
    private val VALID = Regex("^[a-zA-Z][a-zA-Z0-9_]*(\\.[a-zA-Z][a-zA-Z0-9_]*)+$")

    fun isValid(name: String?): Boolean = name != null && name.length <= 255 && VALID.matches(name)

    /** Labels are shown in our dialog, so keep them short and on one line. */
    fun cleanLabel(label: String?, fallback: String): String =
        label?.replace(Regex("[\\r\\n\\t]+"), " ")?.trim()?.take(60)?.ifEmpty { null } ?: fallback
}
