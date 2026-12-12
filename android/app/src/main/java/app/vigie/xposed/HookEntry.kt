package app.vigie.xposed

import android.app.AppOpsManager
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.os.Binder
import android.os.SystemClock
import android.os.UserHandle
import de.robv.android.xposed.IXposedHookLoadPackage
import de.robv.android.xposed.XC_MethodHook
import de.robv.android.xposed.XposedBridge
import de.robv.android.xposed.XposedHelpers
import de.robv.android.xposed.callbacks.XC_LoadPackage
import java.util.concurrent.ConcurrentHashMap

/**
 * Module Xposed (Vector, LSPosed…), chargé dans system_server (portée « android »).
 * Il observe les opérations AppOps sensibles (caméra, micro, localisation) au moment où elles ont lieu
 * et les transmet à Vigie par une diffusion explicite que seul le système peut émettre.
 *
 * Il n'agit sur rien : il ne fait que signaler. Toute erreur est avalée pour ne jamais faire planter system_server.
 */
class HookEntry : IXposedHookLoadPackage {

    override fun handleLoadPackage(lpparam: XC_LoadPackage.LoadPackageParam) {
        if (lpparam.packageName != "android") return
        val cls = runCatching {
            XposedHelpers.findClass("com.android.server.appop.AppOpsService", lpparam.classLoader)
        }.getOrElse { XposedBridge.log("Vigie: AppOpsService introuvable : $it"); return }

        // Les signatures changent selon les versions : on accroche toutes les surcharges
        // et on retrouve (code, uid, paquet) par position et par type.
        val hook = object : XC_MethodHook() {
            override fun afterHookedMethod(param: MethodHookParam) {
                try { onOp(param) } catch (_: Throwable) { }
            }
        }
        for (m in listOf("noteOperation", "startOperation", "noteProxyOperation")) {
            runCatching { XposedBridge.hookAllMethods(cls, m, hook) }
                .onSuccess { XposedBridge.log("Vigie: ${it.size} hook(s) sur $m") }
        }
    }

    private val lastSent = ConcurrentHashMap<String, Long>()

    private fun onOp(param: XC_MethodHook.MethodHookParam) {
        val args = param.args
        val code = args.firstOrNull { it is Int } as? Int ?: return
        val op = OPS[code] ?: return
        // Mode renvoyé : seul un accès autorisé (MODE_ALLOWED) nous intéresse.
        if (!resultAllowed(param.result)) return
        val ints = args.filterIsInstance<Int>()
        val uid = ints.getOrNull(1) ?: return
        val pkg = args.firstOrNull { it is String && it.contains('.') } as? String ?: return
        if (pkg == SELF) return

        // Limitation : une diffusion par (op, paquet) toutes les 5 s au plus.
        val key = "$op|$pkg"
        val now = SystemClock.elapsedRealtime()
        if ((lastSent[key] ?: 0L) + 5_000 > now) return
        lastSent[key] = now

        val ctx = currentContext(param.thisObject) ?: return
        val ident = Binder.clearCallingIdentity()
        try {
            val i = Intent(HookEventReceiver.ACTION)
                .setComponent(ComponentName(SELF, HookEventReceiver::class.java.name))
                .putExtra(HookEventReceiver.EXTRA_OP, op)
                .putExtra(HookEventReceiver.EXTRA_PKG, pkg)
                .putExtra(HookEventReceiver.EXTRA_UID, uid)
                .putExtra(HookEventReceiver.EXTRA_START, param.method.name == "startOperation")
                .addFlags(Intent.FLAG_RECEIVER_FOREGROUND or Intent.FLAG_INCLUDE_STOPPED_PACKAGES)
            val all = XposedHelpers.getStaticObjectField(UserHandle::class.java, "ALL") as UserHandle
            XposedHelpers.callMethod(ctx, "sendBroadcastAsUser", i, all)
        } finally {
            Binder.restoreCallingIdentity(ident)
        }
    }

    /** Les versions renvoient un Int (mode) ou un SyncNotedAppOp contenant le mode. */
    private fun resultAllowed(r: Any?): Boolean = when (r) {
        is Int -> r == AppOpsManager.MODE_ALLOWED
        null -> false
        else -> runCatching { XposedHelpers.callMethod(r, "getOpMode") as Int == AppOpsManager.MODE_ALLOWED }
            .getOrDefault(false)
    }

    private fun currentContext(service: Any): Context? =
        runCatching { XposedHelpers.getObjectField(service, "mContext") as Context }.getOrNull()

    companion object {
        const val SELF = "app.vigie"
        /** Codes AppOps stables depuis Android 4.4. */
        val OPS = mapOf(0 to "COARSE_LOCATION", 1 to "FINE_LOCATION", 26 to "CAMERA", 27 to "RECORD_AUDIO")
    }
}
