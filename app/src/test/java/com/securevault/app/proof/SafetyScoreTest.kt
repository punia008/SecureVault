package com.securevault.app.proof

import com.securevault.app.proof.SafetyScore.Facts
import com.securevault.app.proof.SafetyScore.Fix
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class SafetyScoreTest {
    private val perfectPersonal = Facts(
        vaultSide = false, hasVault = true, shieldOn = true, screenLock = true, spyDanger = 0, unknownApps = 0,
        patchDays = 20, rootSigns = 0, upiLinkGuard = true,
    )
    private val perfectVault = Facts(
        vaultSide = true, shieldOn = true, screenLock = true, patchDays = 20, rootSigns = 0, trapsSet = true,
        autoProtect = true, quarantined = 0, upiLinkGuard = true,
    )

    @Test fun perfectIs100() {
        assertEquals(100, SafetyScore.compute(perfectPersonal).score)
        assertEquals(100, SafetyScore.compute(perfectVault).score)
        assertTrue(SafetyScore.compute(perfectPersonal).todo.isEmpty())
    }

    @Test fun nothingSetUpIsLow() {
        val r = SafetyScore.compute(Facts(vaultSide = false, shieldOn = false, screenLock = false, patchDays = 400, rootSigns = 0))
        assertTrue("${r.score}", r.score < 50)
    }

    @Test fun missingShieldCostsItsWeight() {
        assertEquals(80, SafetyScore.compute(perfectPersonal.copy(shieldOn = false)).score)
        assertEquals(Fix.TURN_ON_SHIELD, SafetyScore.compute(perfectPersonal.copy(shieldOn = false)).todo.first().fix)
    }

    @Test fun aSpyAppCapsTheScoreAndComesFirst() {
        val r = SafetyScore.compute(perfectPersonal.copy(spyDanger = 1, upiLinkGuard = false))
        assertTrue("${r.score}", r.score <= 45)
        assertEquals(Fix.SPY_CHECK, r.todo.first().fix)
    }

    @Test fun rootAndQuarantineAreDangers() {
        assertTrue(SafetyScore.compute(perfectPersonal.copy(rootSigns = 2)).score <= 45)
        assertTrue(SafetyScore.compute(perfectVault.copy(quarantined = 1)).score <= 45)
    }

    @Test fun unknownPatchAgeIsNotPunished() {
        assertEquals(100, SafetyScore.compute(perfectPersonal.copy(patchDays = null)).score)
        assertEquals(90, SafetyScore.compute(perfectPersonal.copy(patchDays = SafetyScore.PATCH_OLD_DAYS + 1)).score)
    }
}
