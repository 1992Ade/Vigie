package app.vigie.vpn

import android.content.Intent
import android.net.ConnectivityManager
import android.net.VpnService
import android.os.ParcelFileDescriptor
import android.system.OsConstants
import app.vigie.VigieApp
import app.vigie.data.Severity
import app.vigie.data.Source
import app.vigie.util.Apps
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import java.io.FileInputStream
import java.io.FileOutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress

/**
 * VPN « DNS seulement » : le tunnel ne reçoit que le trafic vers un faux serveur DNS (10.111.222.53).
 * Le reste du trafic ne passe pas par l'app (pas de pile TCP à réimplémenter, pas d'impact sur le débit).
 * Chaque requête est comparée aux indicateurs et à la liste de blocage, puis relayée au résolveur amont.
 */
class DnsVpnService : VpnService() {
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private var tun: ParcelFileDescriptor? = null
    private val app get() = application as VigieApp
    @Volatile private var blocklist: Set<String> = emptySet()

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_STOP) { shutdown(); return START_NOT_STICKY }
        if (intent?.action == ACTION_RELOAD) { reloadBlocklist(); return START_STICKY }
        if (tun == null) start()
        return START_STICKY
    }

    private fun start() {
        tun = Builder()
            .setSession("Vigie DNS")
            .addAddress(TUN_ADDR, 32)
            .addDnsServer(FAKE_DNS)
            .addRoute(FAKE_DNS, 32)
            .setBlocking(true)
            .setMtu(1500)
            .addDisallowedApplication(packageName)   // nos propres requêtes (mise à jour IOC) sortent normalement
            .establish() ?: return
        DnsCache.active = true
        scope.launch { blocklist = app.db.blocks().allDomains().map { it.lowercase() }.toSet() }
        scope.launch { loop(tun!!) }
    }

    /** Rechargement de la liste de blocage après une réaction ou une modification manuelle. */
    fun reloadBlocklist() = scope.launch { blocklist = app.db.blocks().allDomains().map { it.lowercase() }.toSet() }

    private suspend fun loop(fd: ParcelFileDescriptor) {
        val input = FileInputStream(fd.fileDescriptor)
        val output = FileOutputStream(fd.fileDescriptor)
        val buf = ByteArray(32767)
        while (scope.isActive) {
            val n = runCatching { input.read(buf) }.getOrDefault(-1)
            if (n <= 0) break
            val pkt = Packets.parseUdp4(buf, n) ?: continue
            if (pkt.dstPort != 53) continue
            scope.launch { handle(pkt, output) }
        }
    }

    private suspend fun handle(pkt: Packets.UdpPacket, out: FileOutputStream) {
        val q = DnsMessage.question(pkt.payload) ?: return
        val name = q.name.lowercase()

        val ioc = app.iocs.matchDomain(name)
        val manual = blocklist.contains(name) || blocklist.any { name.endsWith(".$it") }
        if ((ioc != null || manual) && app.prefs.dnsFilterEnabled) {
            write(out, Packets.buildUdp4Reply(pkt, DnsMessage.nxdomain(pkt.payload, q)))
            val owner = ownerOf(pkt)
            if (ioc != null) {
                app.events.report(
                    Source.DNS, Severity.CRITICAL, "ioc_domain", "Domaine malveillant connu bloqué",
                    "$name correspond aux indicateurs « ${ioc.campaign} ». Requête bloquée." +
                        (owner?.let { "\nOrigine probable : $it" } ?: ""),
                    pkg = owner, target = name,
                )
            }
            return
        }

        val reply = forward(pkt.payload) ?: return
        DnsMessage.answerAddresses(reply).forEach { ip ->
            DnsCache.put(ip, name)
            app.iocs.matchIp(ip)?.let { hit ->
                app.events.report(Source.DNS, Severity.HIGH, "ioc_ip_resolved", "Un domaine pointe vers une IP malveillante",
                    "$name → $ip (indicateurs « ${hit.campaign} »)", target = ip)
            }
        }
        write(out, Packets.buildUdp4Reply(pkt, reply))
    }

    private fun forward(query: ByteArray): ByteArray? = runCatching {
        DatagramSocket().use { s ->
            protect(s)                         // ce socket ne repasse pas par le tunnel
            s.soTimeout = 5000
            val upstream = InetAddress.getByName(app.prefs.upstreamDns)
            s.send(DatagramPacket(query, query.size, upstream, 53))
            val rb = ByteArray(4096)
            val rp = DatagramPacket(rb, rb.size)
            s.receive(rp)
            rb.copyOf(rp.length)
        }
    }.getOrNull()

    /** App à l'origine de la requête, si le système la connaît (souvent le résolveur lui-même). */
    private fun ownerOf(p: Packets.UdpPacket): String? = runCatching {
        val cm = getSystemService(ConnectivityManager::class.java)
        val uid = cm.getConnectionOwnerUid(
            OsConstants.IPPROTO_UDP,
            InetSocketAddress(InetAddress.getByAddress(p.src), p.srcPort),
            InetSocketAddress(InetAddress.getByAddress(p.dst), p.dstPort),
        )
        if (uid < 0 || Apps.isPlatform(uid)) null else Apps.forUid(this, uid)
    }.getOrNull()

    @Synchronized private fun write(out: FileOutputStream, bytes: ByteArray) {
        runCatching { out.write(bytes) }
    }

    private fun shutdown() {
        DnsCache.active = false
        scope.cancel()
        runCatching { tun?.close() }
        tun = null
        stopSelf()
    }

    override fun onRevoke() { shutdown(); super.onRevoke() }
    override fun onDestroy() { shutdown(); super.onDestroy() }

    companion object {
        const val ACTION_STOP = "app.vigie.vpn.STOP"
        const val ACTION_RELOAD = "app.vigie.vpn.RELOAD"
        private const val TUN_ADDR = "10.111.222.1"
        private const val FAKE_DNS = "10.111.222.53"
    }
}
