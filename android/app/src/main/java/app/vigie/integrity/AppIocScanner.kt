package app.vigie.integrity

import android.content.Context
import app.vigie.VigieApp
import app.vigie.data.Severity
import app.vigie.data.Source
import app.vigie.monitor.Detector
import app.vigie.util.Apps
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive

/** Fonctionne sans root : la liste des apps et leurs certificats sont accessibles à toute app (QUERY_ALL_PACKAGES). */
class AppIocScanner(private val ctx: Context, private val app: VigieApp) : Detector {
    override val name = "apps espionnes"

    override suspend fun run() {
        delay(20_000)   // laisse le temps aux indicateurs de se charger
        while (currentCoroutineContext().isActive) {
            runCatching { scan() }
            delay(15 * 60_000L)
        }
    }

    /** Apps installées figurant dans les indicateurs (identifiant ou certificat de signature) : stalkerwares, espions. */
    suspend fun scan() {
        val pm = ctx.packageManager
        val flags = android.content.pm.PackageManager.GET_SIGNING_CERTIFICATES
        for (info in runCatching { pm.getInstalledPackages(flags) }.getOrDefault(emptyList())) {
            val pkg = info.packageName
            val byId = app.iocs.matchApp(pkg)
            val byCert = info.signingInfo?.apkContentsSigners?.firstNotNullOfOrNull { sig ->
                val raw = sig.toByteArray()
                listOf("SHA-1", "SHA-256").firstNotNullOfOrNull { algo ->
                    app.iocs.matchCert(java.security.MessageDigest.getInstance(algo).digest(raw).joinToString("") { "%02x".format(it) })
                }
            }
            val hit = byId ?: byCert ?: continue
            app.events.report(Source.INTEGRITY, Severity.CRITICAL, "ioc_app", "Application espionne connue installée",
                "${Apps.label(ctx, pkg)} ($pkg) correspond aux indicateurs « ${hit.campaign} »" +
                    (if (byId == null) " (certificat de signature)" else "") + ". Désinstallez-la et changez vos mots de passe.",
                pkg = pkg, once = true)
        }
    }

}
