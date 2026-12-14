package com.securevault.app.trap

import java.security.SecureRandom

/**
 * Trap data ("honeytokens"): fake secrets we plant in the vault. Each one carries a link with a unique
 * name under [DOMAIN]. Nothing real ever looks up that name, so when an app in the vault does, it read
 * the trap and is using what it stole. The Shield and the network log both see the lookup and name the app.
 *
 * Honest limit: we only notice when the stolen data is used *on this phone*. A thief that uploads the
 * fake data and opens it elsewhere is invisible until we run our own trap server (see [DOMAIN]).
 */
object Traps {
    /**
     * Under the ".internal" top-level name, which ICANN reserved for private use (2024): it never resolves
     * on the internet, so a lookup that escapes the Shield leaks nothing to anyone. The Shield answers
     * "no such name" itself and never forwards it.
     */
    const val DOMAIN = "vault-backup.internal"

    enum class Kind(val word: String, val title: String, val where: String) {
        PHOTO("wallet", "Photo of a crypto wallet recovery phrase", "Pictures/Screenshots"),
        NOTE("netbanking", "Note with passwords and a bank login", "Documents or Download"),
        CONTACT("support", "Contact \"Bank Support\" with a login link", "Vault contacts"),
    }

    data class Trap(val token: String, val kind: Kind, val created: Long, val uri: String = "") {
        val host: String get() = "${kind.word}-$token.$DOMAIN"
        val link: String get() = "https://$host/login"
    }

    private const val ALPHABET = "abcdefghijkmnpqrstuvwxyz23456789" // no look-alikes (l/1, o/0)

    fun newToken(random: SecureRandom = SecureRandom()): String =
        (1..10).map { ALPHABET[random.nextInt(ALPHABET.length)] }.joinToString("")

    fun isTrapHost(name: String): Boolean {
        val n = name.lowercase().trimEnd('.')
        return n == DOMAIN || n.endsWith(".$DOMAIN")
    }

    /** The planted trap this name belongs to. Null for a name under [DOMAIN] that matches none of them. */
    fun match(traps: List<Trap>, name: String): Trap? {
        val n = name.lowercase().trimEnd('.')
        return traps.firstOrNull { n == it.host || n.endsWith("." + it.host) }
    }

    /**
     * Twelve real-looking recovery words. Photo stealers (SparkCat, SparkKitty, 2025) read wallet phrases
     * out of gallery pictures with OCR; this gives them something to find. It is random: no wallet, no money.
     */
    fun fakeRecoveryPhrase(random: SecureRandom = SecureRandom()): List<String> =
        (1..12).map { WORDS[random.nextInt(WORDS.size)] }

    fun noteText(trap: Trap, random: SecureRandom = SecureRandom()): String {
        fun pw() = (1..10).map { "ABCDEFGHJKMNPQRSTUVWXYZabcdefghjkmnpqrstuvwxyz23456789!@#"[random.nextInt(56)] }.joinToString("")
        return "My passwords (don't delete)\n\n" +
            "Net banking: ${trap.link}\n" +
            "Customer ID: ${10_000_000 + random.nextInt(89_999_999)}\n" +
            "Password: ${pw()}\n\n" +
            "Gmail password: ${pw()}\n" +
            "UPI PIN reminder: see the bank link above\n"
    }

    fun encode(traps: List<Trap>): String =
        traps.joinToString("\n") { listOf(it.token, it.kind.name, it.created.toString(), it.uri).joinToString("\t") }

    fun decode(text: String): List<Trap> = text.lineSequence().mapNotNull { line ->
        val f = line.split('\t')
        if (f.size < 3) return@mapNotNull null
        val kind = runCatching { Kind.valueOf(f[1]) }.getOrNull() ?: return@mapNotNull null
        Trap(f[0], kind, f[2].toLongOrNull() ?: 0L, f.getOrElse(3) { "" })
    }.toList()

    /** Common words from the public BIP-39 English list (MIT). */
    private val WORDS = (
        "abandon ability able about above absent absorb abstract absurd abuse access accident account accuse " +
            "achieve acid acoustic acquire across act action actor actress actual adapt add addict address adjust " +
            "admit adult advance advice aerobic affair afford afraid again age agent agree ahead aim air airport " +
            "aisle alarm album alcohol alert alien all alley allow almost alone alpha already also alter always " +
            "amateur amazing among amount amused analyst anchor ancient anger angle angry animal ankle announce " +
            "annual another answer antenna antique anxiety any apart apology appear apple approve april arch " +
            "arctic area arena argue arm armed armor army around arrange arrest arrive arrow art artefact artist " +
            "artwork ask aspect assault asset assist assume asthma athlete atom attack attend attitude attract " +
            "auction audit august aunt author auto autumn average avocado avoid awake aware away awesome awful " +
            "awkward axis baby bachelor bacon badge bag balance balcony ball bamboo banana banner bar barely " +
            "bargain barrel base basic basket battle beach bean beauty because become beef before begin behave " +
            "behind believe below belt bench benefit best betray better between beyond bicycle bid bike bind " +
            "biology bird birth bitter black blade blame blanket blast bleak bless blind blood blossom blouse blue"
        ).split(' ')
}
