package app.vigie.export

import android.content.Context
import android.net.Uri
import android.os.Build
import app.vigie.BuildConfig
import app.vigie.VigieApp
import app.vigie.data.Event
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json

/**
 * Export du journal en JSON (format défini dans shared/event-format.md),
 * commun à Android et iOS, et exploitable par le futur serveur témoin ou en complément de MVT.
 */
object Exporter {
    @Serializable
    data class Export(
        val format: String = "vigie-events/1",
        val platform: String = "android",
        val appVersion: String,
        val device: String,
        val osVersion: String,
        val exportedAt: Long,
        val iocCount: Int,
        val events: List<Event>,
    )

    private val json = Json { prettyPrint = true; encodeDefaults = true }

    suspend fun write(ctx: Context, uri: Uri) = withContext(Dispatchers.IO) {
        val app = ctx.applicationContext as VigieApp
        val export = Export(
            appVersion = BuildConfig.VERSION_NAME,
            device = "${Build.MANUFACTURER} ${Build.MODEL}",
            osVersion = "Android ${Build.VERSION.RELEASE} (SDK ${Build.VERSION.SDK_INT}), ${Build.DISPLAY}",
            exportedAt = System.currentTimeMillis(),
            iocCount = app.prefs.iocCount,
            events = app.db.events().all(),
        )
        ctx.contentResolver.openOutputStream(uri, "wt")!!.use {
            it.write(json.encodeToString(Export.serializer(), export).toByteArray())
        }
    }
}
