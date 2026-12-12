package app.vigie.net

import android.app.usage.NetworkStats
import android.app.usage.NetworkStatsManager
import android.content.Context
import android.net.ConnectivityManager
import app.vigie.VigieApp
import app.vigie.data.BaselineEntry
import app.vigie.data.Severity
import app.vigie.data.Source
import app.vigie.monitor.Detector
import app.vigie.monitor.DeviceState
import app.vigie.root.Cmd
import app.vigie.root.Root
import app.vigie.util.Apps
import app.vigie.vpn.DnsCache
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import java.net.InetAddress

/**
 * Lecture root des tables de sockets du noyau (/proc/net/tcp*, udp*).
 * Contrairement au VPN, elle voit aussi ce qui contourne le tunnel.
 */
class ConnectionMonitor(private val ctx: Context, private val app: VigieApp) : Detector {
    override val name = "connexions"

    data class Sock(val proto: String, val local: String, val lport: Int, val remote: String, val rport: Int,
                    val state: Int, val uid: Int)

    private var lastVolumeCheck = 0L

    override suspend fun run() {
        while (currentCoroutineContext().isActive) {
            val socks = listOf("tcp", "tcp6", "udp", "udp6").flatMap { parse(it, Root.run(Cmd.cat("/proc/net/$it"))) }
            checkRemotes(socks)
            checkListeners(socks)
            if (System.currentTimeMillis() - lastVolumeCheck > 15 * 60_000L) {
                lastVolumeCheck = System.currentTimeMillis()
                checkScreenOffUploads()
            }
            delay(app.prefs.pollSeconds * 1000L * DeviceState.idleFactor())
        }
    }

    private suspend fun checkRemotes(socks: List<Sock>) {
        for (s in socks) {
            if (s.state != TCP_ESTABLISHED && !s.proto.startsWith("udp")) continue
            if (isLocal(s.remote)) continue
            val who = Apps.forUid(ctx, s.uid)
            app.iocs.matchIp(s.remote)?.let { hit ->
                app.events.report(Source.NETWORK, Severity.CRITICAL, "ioc_ip_conn", "Connexion vers une IP malveillante connue",
                    "$who est connecté à ${endpoint(s.remote, s.rport)} (indicateurs « ${hit.campaign} »).",
                    pkg = who, target = s.remote)
            }
            // Connexion TCP directe vers une IP jamais résolue par DNS : typique d'un implant
            // qui code ses serveurs en dur (ou d'un trafic qui contourne notre DNS).
            // Info seulement : beaucoup d'apps (messageries, Google) se connectent à des IP fixes ou
            // réutilisent des réponses DNS antérieures au démarrage du VPN.
            if (DnsCache.active && s.proto.startsWith("tcp") && !Apps.isPlatform(s.uid) && s.uid != android.os.Process.myUid() &&
                DnsCache.domainFor(s.remote) == null && s.rport !in COMMON_NOISE_PORTS) {
                app.events.report(Source.NETWORK, Severity.INFO, "no_dns_conn", "Connexion sans requête DNS",
                    "$who → ${endpoint(s.remote, s.rport)} sans résolution DNS préalable.",
                    pkg = who, target = s.remote)
            }
        }
    }

    /** Ports en écoute : un service qui écoute sur toutes les interfaces permet un accès entrant. */
    private suspend fun checkListeners(socks: List<Sock>) {
        val listening = socks.filter { it.proto.startsWith("tcp") && it.state == TCP_LISTEN && !isLoopback(it.local) }
        val current = listening.map { "${Apps.forUid(ctx, it.uid)}:${it.lport}" }.toSortedSet()
        val key = "listeners"
        val dao = app.db.baseline()
        val base = dao.get(key)?.value?.split(',')?.filter { it.isNotEmpty() }?.toSet()
        if (base == null) { dao.put(BaselineEntry(key, current.joinToString(","))); return }
        for (l in current - base) {
            val who = l.substringBeforeLast(':')
            app.events.report(Source.NETWORK, Severity.MEDIUM, "new_listener", "Nouveau port ouvert aux connexions entrantes",
                "$who écoute sur le port ${l.substringAfterLast(':')} (toutes interfaces).", pkg = who, target = l, once = true)
        }
        if (current != base) dao.put(BaselineEntry(key, (base + current).joinToString(",")))
    }

    /** Gros envoi de données pendant une longue période écran éteint (granularité grossière : voir README). */
    private suspend fun checkScreenOffUploads() {
        if (!DeviceState.screenOffFor(30 * 60_000L)) return
        val nsm = ctx.getSystemService(NetworkStatsManager::class.java) ?: return
        val start = DeviceState.screenOffSince; val end = System.currentTimeMillis()
        val tx = HashMap<Int, Long>(); val rx = HashMap<Int, Long>()
        for (type in intArrayOf(ConnectivityManager.TYPE_WIFI, ConnectivityManager.TYPE_MOBILE)) {
            val stats = runCatching { nsm.querySummary(type, null, start, end) }.getOrNull() ?: continue
            val b = NetworkStats.Bucket()
            while (stats.hasNextBucket()) {
                stats.getNextBucket(b)
                tx.merge(b.uid, b.txBytes, Long::plus); rx.merge(b.uid, b.rxBytes, Long::plus)
            }
            stats.close()
        }
        for ((uid, t) in tx) {
            if (Apps.isPlatform(uid) || t < UPLOAD_ALERT_BYTES) continue
            if (t < 3 * (rx[uid] ?: 0L)) continue   // téléchargement dominant : synchro, mise à jour…
            val who = Apps.forUid(ctx, uid)
            app.events.report(Source.NETWORK, Severity.MEDIUM, "screen_off_upload", "Envoi de données écran éteint",
                "$who a envoyé ${t / 1_000_000} Mo pendant que l'écran était éteint.", pkg = who)
        }
    }

    private fun parse(proto: String, lines: List<String>): List<Sock> = lines.drop(1).mapNotNull { l ->
        val f = l.trim().split(Regex("\\s+"))
        if (f.size < 8) return@mapNotNull null
        val (la, lp) = addr(f[1]) ?: return@mapNotNull null
        val (ra, rp) = addr(f[2]) ?: return@mapNotNull null
        Sock(proto, la, lp, ra, rp, f[3].toInt(16), f[7].toIntOrNull() ?: -1)
    }

    /** Adresse /proc/net : hex en ordre hôte (petit-boutiste) par mots de 32 bits. */
    private fun addr(s: String): Pair<String, Int>? = runCatching {
        val (h, p) = s.split(':')
        val bytes = h.chunked(8).flatMap { w -> w.chunked(2).map { it.toInt(16).toByte() }.reversed() }.toByteArray()
        var ip = InetAddress.getByAddress(bytes).hostAddress!!
        if (ip.startsWith("::ffff:")) ip = ip.removePrefix("::ffff:")   // IPv4 mappée
        ip to p.toInt(16)
    }.getOrNull()

    /** « ip:port », avec crochets pour l'IPv6 : [2001:db8::1]:443 */
    private fun endpoint(ip: String, port: Int) = if (ip.contains(':')) "[$ip]:$port" else "$ip:$port"

    private fun isLoopback(ip: String) = ip.startsWith("127.") || ip == "::1" || ip == "0:0:0:0:0:0:0:1"
    private fun isLocal(ip: String) = isLoopback(ip) || ip == "0.0.0.0" || ip == "::" || ip.startsWith("0:0:0:0:0:0:0:0") ||
        ip.startsWith("10.") || ip.startsWith("192.168.") || ip.startsWith("169.254.") ||
        Regex("^172\\.(1[6-9]|2\\d|3[01])\\.").containsMatchIn(ip) || ip.startsWith("fe80") || ip.startsWith("fd")

    companion object {
        const val TCP_ESTABLISHED = 0x01
        const val TCP_LISTEN = 0x0A
        const val UPLOAD_ALERT_BYTES = 50_000_000L
        /** Ports pour lesquels l'absence de DNS est banale (NTP, push…). */
        val COMMON_NOISE_PORTS = setOf(123, 5228, 5229, 5230)
    }
}
