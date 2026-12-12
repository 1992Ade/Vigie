package app.vigie

import android.app.Application
import app.vigie.alert.Notifier
import app.vigie.data.Prefs
import app.vigie.data.VigieDb
import app.vigie.ioc.IocRepository
import app.vigie.monitor.EventLog
import app.vigie.response.Responder
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob

/** Point d'entrée : instancie les objets partagés (pas de framework d'injection, volontairement). */
class VigieApp : Application() {
    val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
    lateinit var prefs: Prefs; private set
    val db by lazy { VigieDb.get(this) }
    val iocs by lazy { IocRepository(this) }
    val responder by lazy { Responder(this) }
    val events by lazy { EventLog(this) }
    /** Passe à true dès qu'un événement du module Vector est reçu. */
    @Volatile var hookActive = false

    override fun onCreate() {
        super.onCreate()
        instance = this
        prefs = Prefs(this)
        Notifier.createChannels(this)
    }

    companion object {
        lateinit var instance: VigieApp; private set
    }
}
