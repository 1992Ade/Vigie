package app.vigie.integrity

import android.content.Context
import app.vigie.VigieApp
import app.vigie.data.BaselineEntry
import app.vigie.data.Severity
import app.vigie.data.Source
import app.vigie.monitor.Detector
import app.vigie.monitor.DeviceState
import app.vigie.root.Cmd
import app.vigie.root.Root
import app.vigie.util.Apps
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive

/**
 * Intégrité du système : on mémorise un état de référence au premier passage,
 * puis chaque différence produit une alerte. La référence est ensuite mise à jour
 * (une même modification n'est signalée qu'une fois).
 */
class IntegrityScanner(private val ctx: Context, private val app: VigieApp) : Detector {
    override val name = "intégrité"

    /** Une vérification : produit un ensemble d'éléments à comparer à la référence. */
    private class Check(
        val key: String,
        val severity: Severity,
        val title: String,
        val describe: (String) -> String,
        val reportRemovals: Boolean = false,
        val collect: suspend () -> Set<String>,
    )

    private val checks = listOf(
        Check("root_modules2", Severity.HIGH, "Module root ajouté ou modifié",
            { "Module root : $it. Les modules root s'exécutent au démarrage avec tous les droits." }) {
            // Empreinte légère de chaque fichier de chaque module (date de modification + taille).
            Root.run(Cmd.statTree("/data/adb/modules")).mapNotNull { l ->
                val f = l.split('|', limit = 3)
                if (f.size == 3) "${f[2].removePrefix("/data/adb/modules/")}#${f[0]}-${f[1]}" else null
            }.toSet()
        },
        Check("root_grants", Severity.HIGH, "Nouvelle app avec accès root",
            { "Accès root accordé : ${it.substringAfter(':')} (gestionnaire ${it.substringBefore(':')}). Une app root peut tout lire et tout modifier." }) {
            RootManagers.grantedApps(ctx)
        },
        Check("root_manager_cert", Severity.CRITICAL, "Gestionnaire root nouveau ou re-signé",
            { "${it.substringBefore('#')} est signé par le certificat ${it.substringAfter('#')}. " +
                "S'il s'agit d'un gestionnaire déjà installé, il a été remplacé par une version signée par quelqu'un d'autre." }) {
            RootManagers.managerCertificates(ctx)
        },
        Check("kernel_modules", Severity.HIGH, "Module noyau chargé",
            { "Nouveau module noyau : $it." }) {
            Root.run(Cmd.cat("/proc/modules")).map { it.substringBefore(' ') }.filter { it.isNotEmpty() }.toSet()
        },
        Check("selinux", Severity.HIGH, "État SELinux modifié",
            { "SELinux : $it (devrait être Enforcing)." }) {
            Root.run(Cmd.getenforce()).map { it.trim() }.toSet()
        },
        Check("accessibility", Severity.HIGH, "Nouveau service d'accessibilité",
            { "$it peut désormais lire l'écran et agir à votre place." }) {
            splitSettings(Root.run(Cmd.settingsSecure("enabled_accessibility_services")))
        },
        Check("notif_listeners", Severity.MEDIUM, "Nouvel accès aux notifications",
            { "$it peut lire toutes vos notifications (messages, codes 2FA…)." }) {
            splitSettings(Root.run(Cmd.settingsSecure("enabled_notification_listeners")))
        },
        Check("device_admins", Severity.HIGH, "Nouvel administrateur de l'appareil",
            { "$it a reçu des droits d'administration de l'appareil." }) {
            Root.run(Cmd.dumpsysDevicePolicy()).mapNotNull {
                Regex("""admin=ComponentInfo\{([^}]+)}""").find(it)?.groupValues?.get(1)
            }.toSet()
        },
        Check("user_ca", Severity.HIGH, "Certificat d'autorité ajouté",
            { "Certificat utilisateur $it : il permet d'intercepter le trafic HTTPS des apps qui l'acceptent." }) {
            Root.run(Cmd.ls("/data/misc/user/0/cacerts-added")).mapNotNull {
                it.trim().split(Regex("\\s+")).lastOrNull()?.takeIf { n -> n.endsWith(".0") }
            }.toSet()
        },
        Check("adb", Severity.MEDIUM, "Débogage activé",
            { "Paramètre de débogage : $it." }) {
            buildSet {
                if (Root.run(Cmd.settingsGlobal("adb_enabled")).firstOrNull()?.trim() == "1") add("ADB (USB) activé")
                if (Root.run(Cmd.settingsGlobal("adb_wifi_enabled")).firstOrNull()?.trim() == "1") add("ADB sans fil activé")
            }
        },
        Check("sideloaded", Severity.LOW, "Application installée hors magasin",
            { "$it a été installée depuis une source inconnue." }) {
            // « package:com.x installer=null uid:10123 »
            Root.run(Cmd.thirdPartyPackagesWithInstaller()).mapNotNull { l ->
                val pkg = Regex("""package:(\S+)""").find(l)?.groupValues?.get(1) ?: return@mapNotNull null
                val inst = Regex("""installer=(\S+)""").find(l)?.groupValues?.get(1)
                if (inst == null || inst == "null" || inst !in TRUSTED_INSTALLERS) "$pkg (installeur : ${inst ?: "aucun"})" else null
            }.toSet()
        },
    )

    override suspend fun run() {
        var round = 0
        while (currentCoroutineContext().isActive) {
            // Processus : toutes les 2 min (8 min écran éteint). Réglages et fichiers : toutes les 10 min.
            runCatching { checkProcesses() }
            if (round++ % 5 == 0) for (c in checks) runCatching { compare(c) }
            delay(2 * 60_000L * DeviceState.idleFactor())
        }
    }

    private suspend fun compare(c: Check) {
        val now = c.collect()
        val dao = app.db.baseline()
        val prev = dao.get(c.key)?.value?.split('\n')?.filter { it.isNotEmpty() }?.toSet()
        if (prev == null) { dao.put(BaselineEntry(c.key, now.joinToString("\n"))); return }
        for (added in now - prev) {
            app.events.report(Source.INTEGRITY, c.severity, "integrity_${c.key}", c.title, c.describe(added), target = added, once = true)
        }
        if (c.key == "selinux" && now.none { it.equals("Enforcing", true) }) {
            app.events.report(Source.INTEGRITY, Severity.HIGH, "selinux_permissive", "SELinux n'est pas en mode Enforcing",
                "La principale barrière d'isolation entre apps et système est désactivée.")
        }
        if (now != prev) dao.put(BaselineEntry(c.key, now.joinToString("\n")))
    }

    /**
     * Processus : nom présent dans les indicateurs, exécutable effacé ou lancé depuis un dossier temporaire.
     * Cas particulier : les binaires du gestionnaire root (/data/adb/ksud, ksu/bin, magisk, ap/bin) sont
     * remplacés quand le gestionnaire se met à jour ou installe un module ; le processus en cours garde
     * l'ancien fichier « (deleted) » jusqu'au redémarrage complet. C'est normal : simple info.
     */
    private suspend fun checkProcesses() {
        for (l in Root.run(Cmd.processExes())) {
            val f = l.split('|'); if (f.size < 3) continue
            val (pid, exe, comm) = Triple(f[0], f[1], f[2])
            val path = exe.removeSuffix(" (deleted)")
            val deleted = exe.endsWith("(deleted)")

            // Les noms de processus des indicateurs viennent surtout d'iOS (Pegasus imitait des noms de démons comme
            // « gatekeeperd », qui existe réellement sur Android). Un exécutable des partitions système en lecture seule
            // (vérifiées au démarrage) n'est qu'un homonyme : on ne le signale pas.
            val systemPartition = SYSTEM_PARTITIONS.any { path.startsWith(it) }
            if (!systemPartition) app.iocs.matchProcess(comm)?.let { hit ->
                app.events.report(Source.INTEGRITY, Severity.CRITICAL, "ioc_process", "Processus d'un logiciel espion connu",
                    "$comm (PID $pid, $path) correspond aux indicateurs « ${hit.campaign} ».", target = "$comm|$path", once = true)
            }

            when {
                deleted && ROOT_MANAGER_BINARIES.any { path == it || path.startsWith(it) } ->
                    app.events.report(Source.INTEGRITY, Severity.INFO, "root_manager_binary_replaced",
                        "Binaire du gestionnaire root remplacé",
                        "$comm tourne encore sur l'ancienne version de $path, remplacée par une mise à jour du gestionnaire " +
                            "ou l'installation d'un module. C'est normal ; un redémarrage complet (pas le redémarrage léger) remet tout à jour.",
                        target = path, once = true)
                deleted && path.startsWith("/data/adb/") ->
                    app.events.report(Source.INTEGRITY, Severity.MEDIUM, "deleted_root_binary", "Exécutable root remplacé ou effacé",
                        "PID $pid ($comm) s'exécute depuis $path, effacé depuis son lancement. Vérifiez qu'il appartient à un module que vous avez installé.",
                        target = "$comm|$path", once = true)
                deleted || SUSPICIOUS_DIRS.any { path.startsWith(it) } ->
                    app.events.report(Source.INTEGRITY, Severity.HIGH, "suspicious_process", "Processus suspect",
                        "PID $pid ($comm) s'exécute depuis $exe. Les implants se lancent souvent depuis un dossier temporaire " +
                            "puis effacent leur fichier.", target = "$comm|$path", once = true)
            }
        }
    }

    private fun splitSettings(out: List<String>) = out.firstOrNull()?.trim()
        ?.takeIf { it.isNotEmpty() && it != "null" }?.split(':')?.map { it.trim() }?.filter { it.isNotEmpty() }?.toSet()
        ?: emptySet()

    companion object {
        val SUSPICIOUS_DIRS = listOf("/data/local/tmp", "/dev/", "/sdcard", "/storage/", "/data/data/", "/tmp")
        val SYSTEM_PARTITIONS = listOf("/system/", "/system_ext/", "/vendor/", "/product/", "/odm/", "/apex/")
        /** Binaires des gestionnaires root, réécrits lors des mises à jour et installations de modules. */
        val ROOT_MANAGER_BINARIES = listOf(
            "/data/adb/ksud", "/data/adb/ksu/bin/",                 // KernelSU et dérivés
            "/data/adb/magisk/", "/debug_ramdisk/", "/sbin/",        // Magisk
            "/data/adb/ap/bin/", "/data/adb/apd",                    // APatch, FolkPatch
        )
        /** Installeurs considérés comme fiables (à adapter : /e/OS utilise App Lounge). */
        val TRUSTED_INSTALLERS = setOf(
            "com.android.vending", "foundation.e.apps", "org.fdroid.fdroid", "com.aurora.store",
            "org.fdroid.basic", "com.machiav3lli.fdroid", "dev.imranr.obtainium", "app.vigie",
        )
    }
}
