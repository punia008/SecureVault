package com.securevault.app.trap

import java.security.SecureRandom

/** Made-up people for the vault's address book. Pure, so it can be tested. */
object FakePeople {
    private val FIRST = listOf(
        "Aarav", "Vivaan", "Aditya", "Arjun", "Rohan", "Kabir", "Ishaan", "Rahul", "Amit", "Sanjay", "Vikram", "Manoj",
        "Priya", "Ananya", "Diya", "Kavya", "Neha", "Pooja", "Sneha", "Meera", "Riya", "Sunita", "Anjali", "Divya",
    )
    private val LAST = listOf(
        "Sharma", "Verma", "Gupta", "Singh", "Kumar", "Patel", "Shah", "Mehta", "Iyer", "Nair", "Reddy", "Rao",
        "Joshi", "Das", "Bose", "Khan", "Yadav", "Mishra", "Pandey", "Agarwal",
    )
    private val EXTRA = listOf("Office", "Gym", "Plumber", "Tailor", "Cab", "Milk", "Doctor", "Landlord")

    fun names(count: Int, random: SecureRandom = SecureRandom()): List<String> {
        val out = LinkedHashSet<String>()
        var guard = 0
        while (out.size < count && guard++ < count * 20) {
            val n = "${FIRST[random.nextInt(FIRST.size)]} ${LAST[random.nextInt(LAST.size)]}"
            out += if (random.nextInt(6) == 0) "$n ${EXTRA[random.nextInt(EXTRA.size)]}" else n
        }
        return out.toList()
    }

    /** Indian mobile numbers start with 6-9; after +91 a 0 is never valid, so nobody real gets the calls. */
    fun invalidIndianNumber(random: SecureRandom = SecureRandom()): String {
        val d = (1..9).map { random.nextInt(10) }.joinToString("")
        return "+91 0${d.substring(0, 4)} ${d.substring(4)}"
    }
}
