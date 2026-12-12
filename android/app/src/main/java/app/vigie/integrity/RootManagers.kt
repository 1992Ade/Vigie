package app.vigie.integrity

import android.content.Context
import android.content.pm.PackageManager
import app.vigie.root.Cmd
import app.vigie.root.Root
import app.vigie.util.Apps
import java.security.MessageDigest

/**
 * Surveillance du gestionnaire root lui-même : c'est lui qui décide qui devient root.
 * Un adaptateur par famille : Magisk, KernelSU et dérivés (Next, SukiSU-Ultra, ReSukiSU, OriginSU, KazeSU…), APatch et FolkPatch.
 */
object RootManagers {

    /** Paquets de gestionnaires connus. Magisk peut être renommé (stub caché) : il est aussi repéré par sa base. */
    private val KNOWN_MANAGERS = listOf(
        "com.topjohnwu.magisk", "io.github.vvb2060.magisk", "io.github.huskydg.magisk",
        "me.weishu.kernelsu", "com.rifsxd.ksunext", "com.sukisu.ultra", "com.resukisu.manager",
        "com.originsu.manager", "me.bmax.apatch",
    )
    private val MANAGER_HINTS = listOf("kernelsu", "ksu", "magisk", "apatch", "folkpatch", "sukisu", "resukisu", "kazesu", "originsu")

    /** Apps autorisées à devenir root, quelle que soit la famille du gestionnaire. */
    suspend fun grantedApps(ctx: Context): Set<String> = buildSet {
        // Magisk : table « policies » (policy = 2 : autorisé)
        Root.run(Cmd.magiskAllowedUids()).forEach { l ->
            l.trim().substringAfter("uid=").substringBefore('|').toIntOrNull()?.let { add("magisk:" + Apps.forUid(ctx, it)) }
        }
        // APatch : CSV « pkg,exclude,allow,uid,to_uid,sctx »
        Root.run(Cmd.cat("/data/adb/ap/package_config")).drop(1).forEach { l ->
            val f = l.split(',')
            if (f.size >= 3 && f[2].trim() == "1") add("apatch:" + f[0].trim())
        }
        // KernelSU et dérivés : fichier binaire de profils ; on en extrait les noms de paquets.
        // (Il contient aussi des profils « sans root » : une modification est signalée, à vérifier dans le gestionnaire.)
        val hex = Root.run(Cmd.hex("/data/adb/ksu/.allowlist")).joinToString("")
        if (hex.isNotEmpty()) {
            val bytes = hex.chunked(2).mapNotNull { it.toIntOrNull(16)?.toByte() }.toByteArray()
            Regex("[a-zA-Z][a-zA-Z0-9_]*(\\.[a-zA-Z0-9_]+){1,}").findAll(String(bytes, Charsets.ISO_8859_1))
                .map { it.value }.filter { it.length in 5..200 && it.contains('.') }
                .forEach { add("kernelsu:$it") }
        }
    }

    /** Empreinte du certificat de signature de chaque gestionnaire installé. */
    fun managerCertificates(ctx: Context): Set<String> {
        val pm = ctx.packageManager
        val candidates = pm.getInstalledPackages(0).map { it.packageName }
            .filter { p -> p in KNOWN_MANAGERS || MANAGER_HINTS.any { p.contains(it, ignoreCase = true) } }
        return candidates.mapNotNull { pkg ->
            runCatching {
                val info = pm.getPackageInfo(pkg, PackageManager.GET_SIGNING_CERTIFICATES)
                val signers = info.signingInfo?.apkContentsSigners ?: return@runCatching null
                val sha = signers.joinToString("+") { s ->
                    MessageDigest.getInstance("SHA-256").digest(s.toByteArray()).joinToString("") { "%02x".format(it) }.take(16)
                }
                "$pkg#$sha"
            }.getOrNull()
        }.toSet()
    }
}
