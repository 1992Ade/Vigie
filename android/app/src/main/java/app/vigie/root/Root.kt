package app.vigie.root

import com.topjohnwu.superuser.Shell
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

/**
 * Accès root. Règle de sécurité : AUCUNE commande n'est construite à partir de texte libre.
 * Toutes les commandes passent par [Cmd], qui valide chaque argument (nom de paquet, op, chemin).
 * Le process root est celui de libsu, lié à notre app : aucune autre app ne peut s'en servir.
 */
object Root {
    init {
        Shell.enableVerboseLogging = false
        Shell.setDefaultBuilder(Shell.Builder.create().setFlags(Shell.FLAG_MOUNT_MASTER).setTimeout(10))
    }

    /** true si le gestionnaire root a accordé l'accès. */
    fun available(): Boolean = runCatching { Shell.getShell().isRoot }.getOrDefault(false)

    /**
     * Nouvelle tentative : libsu garde en cache un shell sans root si la demande a expiré
     * (l'utilisateur n'a pas encore répondu à son gestionnaire). On le ferme pour redemander.
     */
    fun recheck(): Boolean {
        Shell.getCachedShell()?.let { if (!it.isRoot) runCatching { it.close() } }
        return available()
    }

    suspend fun run(cmd: Cmd): List<String> = withContext(Dispatchers.IO) {
        if (!available()) return@withContext emptyList()
        val r = Shell.cmd(cmd.line).exec()
        r.out
    }

    suspend fun ok(cmd: Cmd): Boolean = withContext(Dispatchers.IO) {
        available() && Shell.cmd(cmd.line).exec().isSuccess
    }
}

/** Commande root validée. Le constructeur est privé : seules les fabriques ci-dessous existent. */
class Cmd private constructor(val line: String) {
    companion object {
        private val PKG = Regex("^[a-zA-Z][a-zA-Z0-9_]*(\\.[a-zA-Z0-9_]+)+$")
        private val OP = Regex("^[A-Z_]{2,40}$")
        private val SAFE_PATH = Regex("^/[a-zA-Z0-9_./-]{1,200}$")
        private val READABLE_ROOTS = listOf(
            "/proc/", "/data/tombstones", "/data/system/dropbox", "/data/adb/modules",
            "/data/misc/user/", "/data/local/tmp", "/sys/fs/selinux", "/data/adb/ap/", "/data/adb/ksu/",
        )

        private fun pkg(p: String): String { require(PKG.matches(p)) { "paquet invalide" }; return p }
        private fun op(o: String): String { require(OP.matches(o)) { "op invalide" }; return o }
        private fun path(p: String): String {
            require(SAFE_PATH.matches(p) && !p.contains("..")) { "chemin invalide" }
            require(READABLE_ROOTS.any { p.startsWith(it) }) { "chemin hors liste" }
            return p
        }

        // --- Lecture ---
        fun cat(p: String) = Cmd("cat '${path(p)}'")
        fun ls(p: String) = Cmd("ls -la '${path(p)}'")
        /** Liste fichiers + date (epoch) + taille, sans suivre les liens. */
        fun listStat(p: String) = Cmd("find '${path(p)}' -maxdepth 1 -type f -exec stat -c '%Y|%s|%n' {} +")
        fun sha256Dir(p: String) = Cmd("find '${path(p)}' -maxdepth 2 -type f -exec sha256sum {} +")
        /** Empreinte légère (date|taille|chemin) : bien moins coûteuse qu'un SHA-256 de chaque fichier. */
        fun statTree(p: String) = Cmd("find '${path(p)}' -maxdepth 3 -type f -exec stat -c '%Y|%s|%n' {} +")
        /** Contenu binaire en hexadécimal (toybox xxd). */
        fun hex(p: String) = Cmd("xxd -p '${path(p)}'")
        /** UID autorisées par Magisk (sortie « uid=10123 »). */
        fun magiskAllowedUids() = Cmd("magisk --sqlite 'SELECT uid FROM policies WHERE policy=2'")
        fun getenforce() = Cmd("getenforce")
        fun settingsSecure(key: String) = Cmd("settings get secure ${op(key.uppercase()).lowercase()}")
        fun settingsGlobal(key: String) = Cmd("settings get global ${op(key.uppercase()).lowercase()}")
        fun dumpsysAppops(o: String) = Cmd("dumpsys appops --op ${op(o)}")
        fun dumpsysCamera() = Cmd("dumpsys media.camera")
        fun dumpsysAudioRecording() = Cmd("dumpsys audio")
        fun dumpsysDevicePolicy() = Cmd("dumpsys device_policy")
        fun wifiStatus() = Cmd("cmd wifi status")
        fun thirdPartyPackagesWithInstaller() = Cmd("pm list packages -3 -i -U")
        /** Exécutables des processus : détecte ceux lancés depuis un emplacement temporaire ou supprimé. */
        fun processExes() = Cmd(
            "for p in /proc/[0-9]*; do e=\$(readlink \$p/exe 2>/dev/null) && echo \"\${p#/proc/}|\$e|\$(cat \$p/comm 2>/dev/null)\"; done"
        )
        fun screenOn() = Cmd("dumpsys power | grep -m1 'mWakefulness='")

        // --- Actions (réactions) ---
        fun forceStop(p: String) = Cmd("am force-stop ${pkg(p)}")
        fun appopsDeny(p: String, o: String) = Cmd("appops set ${pkg(p)} ${op(o)} ignore")
        fun revokeRuntime(p: String, perm: String): Cmd {
            require(Regex("^android\\.permission\\.[A-Z_]+$").matches(perm)) { "permission invalide" }
            return Cmd("pm revoke ${pkg(p)} $perm")
        }
        fun wifiOff() = Cmd("svc wifi disable")
        fun airplaneOn() = Cmd("cmd connectivity airplane-mode enable")
        fun reboot() = Cmd("svc power reboot")
        /** Accorde à Vigie l'accès aux statistiques réseau par app. */
        fun grantUsageStats(self: String) = Cmd("appops set ${pkg(self)} GET_USAGE_STATS allow")
    }
}
