package app.vigie.data

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import androidx.room.Database
import androidx.room.Room
import androidx.room.RoomDatabase
import androidx.room.TypeConverter
import androidx.room.TypeConverters
import net.zetetic.database.sqlcipher.SupportOpenHelperFactory
import java.security.KeyStore
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

class Converters {
    @TypeConverter fun sev(s: Severity): Int = s.ordinal
    @TypeConverter fun sev(i: Int): Severity = Severity.entries[i]
    @TypeConverter fun src(s: Source): String = s.name
    @TypeConverter fun src(s: String): Source = Source.valueOf(s)
}

@Database(
    entities = [Event::class, BaselineEntry::class, KnownAccessPoint::class, BlockedDomain::class],
    version = 1,
    exportSchema = false,
)
@TypeConverters(Converters::class)
abstract class VigieDb : RoomDatabase() {
    abstract fun events(): EventDao
    abstract fun baseline(): BaselineDao
    abstract fun wifi(): WifiDao
    abstract fun blocks(): BlockDao

    companion object {
        @Volatile private var instance: VigieDb? = null

        fun get(ctx: Context): VigieDb = instance ?: synchronized(this) {
            instance ?: build(ctx.applicationContext).also { instance = it }
        }

        private fun build(ctx: Context): VigieDb {
            System.loadLibrary("sqlcipher")
            val factory = SupportOpenHelperFactory(DbKey.passphrase(ctx))
            return Room.databaseBuilder(ctx, VigieDb::class.java, "vigie.db")
                .openHelperFactory(factory)
                .build()
        }
    }
}

/**
 * Clé de la base : 32 octets aléatoires, chiffrés par une clé AES du Keystore Android
 * (jamais extractible). Seul le texte chiffré est stocké dans les préférences.
 */
private object DbKey {
    private const val ALIAS = "vigie_db_wrap"
    private const val PREF = "dbkey"

    fun passphrase(ctx: Context): ByteArray {
        val prefs = ctx.getSharedPreferences(PREF, Context.MODE_PRIVATE)
        val stored = prefs.getString("wrapped", null)
        if (stored != null) {
            val raw = Base64.decode(stored, Base64.NO_WRAP)
            val iv = raw.copyOfRange(0, 12)
            val ct = raw.copyOfRange(12, raw.size)
            val c = Cipher.getInstance("AES/GCM/NoPadding")
            c.init(Cipher.DECRYPT_MODE, wrapKey(), GCMParameterSpec(128, iv))
            return c.doFinal(ct)
        }
        val secret = ByteArray(32).also { SecureRandom().nextBytes(it) }
        val c = Cipher.getInstance("AES/GCM/NoPadding")
        c.init(Cipher.ENCRYPT_MODE, wrapKey())
        val out = c.iv + c.doFinal(secret)
        prefs.edit().putString("wrapped", Base64.encodeToString(out, Base64.NO_WRAP)).apply()
        return secret
    }

    private fun wrapKey(): SecretKey {
        val ks = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        (ks.getKey(ALIAS, null) as? SecretKey)?.let { return it }
        val gen = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore")
        gen.init(
            KeyGenParameterSpec.Builder(ALIAS, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(256)
                .build()
        )
        return gen.generateKey()
    }
}
