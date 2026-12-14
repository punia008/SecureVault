package com.securevault.app.trap

import android.Manifest
import android.app.admin.DevicePolicyManager
import android.content.ContentProviderOperation
import android.content.Context
import android.content.pm.PackageManager
import android.provider.ContactsContract.CommonDataKinds.Email
import android.provider.ContactsContract.CommonDataKinds.Phone
import android.provider.ContactsContract.CommonDataKinds.StructuredName
import android.provider.ContactsContract.CommonDataKinds.Website
import android.provider.ContactsContract.Data
import android.provider.ContactsContract.RawContacts
import com.securevault.app.vault.Vault

/**
 * Contacts we add to the vault's own address book (the personal one is never touched, and the vault's
 * contacts don't show on the personal side: VaultSetup turns cross-profile search and caller ID off).
 *
 * Two uses: a trap contact with a trap link, and "fake contacts" so an app that demands contacts (loan
 * apps) gets harmless fake people. Every number is invalid on purpose (Indian numbers never start with 0
 * after +91), so a harassing app can't reach a real person.
 */
object TrapContacts {
    private const val MARK = "securevault:"

    fun plant(ctx: Context): Traps.Trap {
        val trap = Traps.Trap(Traps.newToken(), Traps.Kind.CONTACT, System.currentTimeMillis())
        insert(ctx, MARK + "trap:" + trap.token, "Bank Support", fakeNumber(), email = "kyc@${trap.host}", website = trap.link)
        return trap
    }

    fun remove(ctx: Context, trap: Traps.Trap) = deleteMarked(ctx, MARK + "trap:" + trap.token)

    /** Adds [count] harmless fake contacts. Returns how many were added. */
    fun addFakes(ctx: Context, count: Int = 25): Int {
        val names = FakePeople.names(count)
        names.forEach { insert(ctx, MARK + "fake", it, fakeNumber(), null, null) }
        return names.size
    }

    fun removeFakes(ctx: Context): Int = deleteMarked(ctx, MARK + "fake")

    fun fakeCount(ctx: Context): Int = runCatching {
        ctx.contentResolver.query(
            RawContacts.CONTENT_URI, arrayOf(RawContacts._ID),
            "${RawContacts.SOURCE_ID}=? AND ${RawContacts.DELETED}=0", arrayOf(MARK + "fake"), null,
        )?.use { it.count } ?: 0
    }.getOrDefault(0)

    private fun insert(ctx: Context, mark: String, name: String, number: String, email: String?, website: String?) {
        ensurePermission(ctx)
        val ops = arrayListOf(
            ContentProviderOperation.newInsert(RawContacts.CONTENT_URI)
                .withValue(RawContacts.ACCOUNT_TYPE, null)
                .withValue(RawContacts.ACCOUNT_NAME, null)
                .withValue(RawContacts.SOURCE_ID, mark)
                .build(),
            ContentProviderOperation.newInsert(Data.CONTENT_URI)
                .withValueBackReference(Data.RAW_CONTACT_ID, 0)
                .withValue(Data.MIMETYPE, StructuredName.CONTENT_ITEM_TYPE)
                .withValue(StructuredName.DISPLAY_NAME, name)
                .build(),
            ContentProviderOperation.newInsert(Data.CONTENT_URI)
                .withValueBackReference(Data.RAW_CONTACT_ID, 0)
                .withValue(Data.MIMETYPE, Phone.CONTENT_ITEM_TYPE)
                .withValue(Phone.NUMBER, number)
                .withValue(Phone.TYPE, Phone.TYPE_MOBILE)
                .build(),
        )
        if (email != null) {
            ops += ContentProviderOperation.newInsert(Data.CONTENT_URI)
                .withValueBackReference(Data.RAW_CONTACT_ID, 0)
                .withValue(Data.MIMETYPE, Email.CONTENT_ITEM_TYPE)
                .withValue(Email.ADDRESS, email)
                .build()
        }
        if (website != null) {
            ops += ContentProviderOperation.newInsert(Data.CONTENT_URI)
                .withValueBackReference(Data.RAW_CONTACT_ID, 0)
                .withValue(Data.MIMETYPE, Website.CONTENT_ITEM_TYPE)
                .withValue(Website.URL, website)
                .build()
        }
        ctx.contentResolver.applyBatch(android.provider.ContactsContract.AUTHORITY, ops)
    }

    private fun deleteMarked(ctx: Context, mark: String): Int {
        ensurePermission(ctx)
        // A normal delete (not as a sync adapter, which needs an account): Android marks them deleted and
        // removes local contacts itself. fakeCount skips marked ones.
        return ctx.contentResolver.delete(RawContacts.CONTENT_URI, "${RawContacts.SOURCE_ID}=?", arrayOf(mark))
    }

    /** The vault copy is the profile owner, so it grants itself the contacts permission: no dialog. */
    private fun ensurePermission(ctx: Context) {
        check(Vault.isVaultCopy(ctx)) { "Only the vault's address book is ever changed" }
        for (perm in listOf(Manifest.permission.WRITE_CONTACTS, Manifest.permission.READ_CONTACTS)) {
            if (ctx.checkSelfPermission(perm) == PackageManager.PERMISSION_GRANTED) continue
            Vault.dpm(ctx).setPermissionGrantState(Vault.admin(ctx), ctx.packageName, perm, DevicePolicyManager.PERMISSION_GRANT_STATE_GRANTED)
        }
    }

    private val random = java.security.SecureRandom()

    /** +91 0xxxx xxxxx: looks like a number, belongs to nobody. */
    fun fakeNumber(): String = FakePeople.invalidIndianNumber(random)
}
