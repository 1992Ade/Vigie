package app.vigie.util

import android.content.Context
import android.os.Process
import java.util.concurrent.ConcurrentHashMap

/** Correspondance UID -> paquet(s), avec cache. */
object Apps {
    private val cache = ConcurrentHashMap<Int, String>()

    fun forUid(ctx: Context, uid: Int): String {
        if (uid < 0) return "inconnu"
        cache[uid]?.let { return it }
        val name = when {
            uid == 0 -> "root"
            uid == Process.SYSTEM_UID -> "system"
            else -> ctx.packageManager.getPackagesForUid(uid)?.firstOrNull()
                ?: ctx.packageManager.getNameForUid(uid) ?: "uid:$uid"
        }
        cache[uid] = name
        return name
    }

    /** UID système ou noyau (< 10000) : processus de la plateforme, pas une app installée. */
    fun isPlatform(uid: Int) = uid in 0 until Process.FIRST_APPLICATION_UID

    fun label(ctx: Context, pkg: String): String = runCatching {
        val pm = ctx.packageManager
        pm.getApplicationLabel(pm.getApplicationInfo(pkg, 0)).toString()
    }.getOrDefault(pkg)
}
