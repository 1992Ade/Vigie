package app.vigie.wifi

import android.content.Context
import android.net.ConnectivityManager
import android.net.LinkProperties
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.wifi.WifiInfo
import android.os.Build
import androidx.annotation.RequiresApi
import app.vigie.VigieApp
import app.vigie.data.BaselineEntry
import app.vigie.data.KnownAccessPoint
import app.vigie.data.Severity
import app.vigie.data.Source
import app.vigie.monitor.Detector
import app.vigie.monitor.DeviceState
import app.vigie.root.Cmd
import app.vigie.root.Root
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.withTimeoutOrNull
import java.net.Inet4Address

/**
 * Surveillance du Wi-Fi : réseaux ouverts, faux points d'accès (« evil twin »),
 * changement de sécurité, usurpation ARP de la passerelle, changement de DNS.
 */
class WifiWatchdog(private val ctx: Context, private val app: VigieApp) : Detector {
    override val name = "wifi"
    private val cm = ctx.getSystemService(ConnectivityManager::class.java)
    private val changes = Channel<Unit>(Channel.CONFLATED)
    @Volatile private var caps: NetworkCapabilities? = null
    @Volatile private var link: LinkProperties? = null

    /** Session Wi-Fi courante : MAC de la passerelle observée au début. */
    private var sessionSsid: String? = null
    private var sessionGatewayMac: String? = null

    /** Rappel réseau ; FLAG_INCLUDE_LOCATION_INFO (Android 12+) donne SSID/BSSID quand c'est permis. */
    private inner class Callback : ConnectivityManager.NetworkCallback {
        constructor() : super()
        @RequiresApi(31) constructor(flags: Int) : super(flags)
        override fun onCapabilitiesChanged(n: Network, c: NetworkCapabilities) { caps = c; changes.trySend(Unit) }
        override fun onLinkPropertiesChanged(n: Network, l: LinkProperties) { link = l; changes.trySend(Unit) }
        override fun onLost(n: Network) { caps = null; link = null; sessionSsid = null; sessionGatewayMac = null }
    }

    private val callback: Callback =
        if (Build.VERSION.SDK_INT >= 31) Callback(ConnectivityManager.NetworkCallback.FLAG_INCLUDE_LOCATION_INFO) else Callback()

    override suspend fun run() {
        cm.registerNetworkCallback(
            NetworkRequest.Builder().addTransportType(NetworkCapabilities.TRANSPORT_WIFI).build(), callback)
        while (currentCoroutineContext().isActive) {
            // Réveil à chaque changement, ou périodiquement pour la surveillance ARP.
            // Réveil sur changement de réseau ; sinon contrôle ARP périodique (plus espacé écran éteint).
            withTimeoutOrNull(app.prefs.pollSeconds * 2000L * DeviceState.idleFactor()) { changes.receive() }
            if (caps != null) runCatching { check() }
            delay(500)
        }
    }

    fun close() = runCatching { cm.unregisterNetworkCallback(callback) }

    data class ApInfo(val ssid: String, val bssid: String, val security: Int)

    private suspend fun current(): ApInfo? {
        // Avec root : informations complètes, sans permission de localisation.
        val status = Root.run(Cmd.wifiStatus()).joinToString(" ")
        if (status.isNotEmpty()) {
            val ssid = Regex("""SSID: "?([^",]*)"?,""").find(status)?.groupValues?.get(1)
            val bssid = Regex("""BSSID: ([0-9a-fA-F:]{17})""").find(status)?.groupValues?.get(1)
            val sec = Regex("""Security type: (-?\d+)""").find(status)?.groupValues?.get(1)?.toIntOrNull()
            if (ssid != null && bssid != null) return ApInfo(ssid, bssid.lowercase(), sec ?: -1)
        }
        // Sans root : WifiInfo transmis par le callback (SSID masqué sans localisation).
        val wi = caps?.transportInfo as? WifiInfo ?: return null
        val sec = if (Build.VERSION.SDK_INT >= 31) wi.currentSecurityType else -1
        return ApInfo(wi.ssid.trim('"'), (wi.bssid ?: "").lowercase(), sec)
    }

    private suspend fun check() {
        val ap = current() ?: return
        val c = caps
        if (c != null && c.hasCapability(NetworkCapabilities.NET_CAPABILITY_CAPTIVE_PORTAL)) {
            app.events.report(Source.WIFI, Severity.INFO, "captive_portal", "Portail captif",
                "Le réseau « ${ap.ssid} » demande une page de connexion. N'y saisissez aucun identifiant personnel.",
                target = ap.ssid)
        }

        // 1. Sécurité du réseau
        when (ap.security) {
            SEC_OPEN -> app.events.report(Source.WIFI, Severity.MEDIUM, "open_wifi", "Réseau Wi-Fi ouvert",
                "« ${ap.ssid} » n'est pas chiffré : quiconque à proximité peut observer ou manipuler le trafic.", target = ap.ssid)
            SEC_WEP -> app.events.report(Source.WIFI, Severity.MEDIUM, "wep_wifi", "Chiffrement Wi-Fi obsolète (WEP)",
                "« ${ap.ssid} » utilise WEP, cassable en quelques minutes.", target = ap.ssid)
        }

        // 2. Point d'accès connu ? (comparaison au premier passage)
        if (ap.ssid.isNotEmpty() && ap.ssid != "<unknown ssid>" && ap.bssid.isNotEmpty()) {
            val dao = app.db.wifi()
            val known = dao.forSsid(ap.ssid)
            val strongest = known.maxOfOrNull { strength(it.security.toIntOrNull() ?: -1) } ?: -1
            if (known.isNotEmpty() && strength(ap.security) < strongest) {
                app.events.report(Source.WIFI, Severity.HIGH, "wifi_downgrade", "Possible faux point d'accès",
                    "« ${ap.ssid} » est d'habitude mieux protégé. Ce point d'accès (${ap.bssid}) utilise une sécurité plus faible : " +
                        "c'est la signature d'un « evil twin ».", target = ap.bssid)
            } else if (known.isNotEmpty() && known.none { it.bssid == ap.bssid } &&
                known.none { it.bssid.take(8) == ap.bssid.take(8) }) {
                app.events.report(Source.WIFI, Severity.LOW, "wifi_new_vendor", "Nouveau matériel pour un réseau connu",
                    "« ${ap.ssid} » est émis par un appareil d'un autre constructeur (${ap.bssid}) que d'habitude.",
                    target = ap.bssid)
            }
            dao.put(KnownAccessPoint(ap.ssid, ap.bssid, ap.security.toString(),
                firstSeen = known.firstOrNull { it.bssid == ap.bssid }?.firstSeen ?: System.currentTimeMillis()))

            // 3. Serveurs DNS imposés par ce réseau
            val dns = link?.dnsServers?.map { it.hostAddress }?.sorted()?.joinToString(",") ?: ""
            if (dns.isNotEmpty()) {
                val key = "dns:${ap.ssid}"
                val prev = app.db.baseline().get(key)?.value
                if (prev != null && prev != dns) app.events.report(Source.WIFI, Severity.MEDIUM, "wifi_dns_changed",
                    "Le DNS du réseau a changé", "« ${ap.ssid} » annonçait $prev, il annonce maintenant $dns.", target = ap.ssid)
                app.db.baseline().put(BaselineEntry(key, dns))
            }
        }

        // 4. Usurpation ARP : la MAC de la passerelle change en cours de session,
        //    ou une autre IP du réseau partage la MAC de la passerelle.
        checkArp(ap)
    }

    private suspend fun checkArp(ap: ApInfo) {
        val gw = link?.routes?.firstOrNull { it.isDefaultRoute && it.gateway is Inet4Address }?.gateway?.hostAddress ?: return
        val arp = Root.run(Cmd.cat("/proc/net/arp")).drop(1).mapNotNull {
            val f = it.trim().split(Regex("\\s+")); if (f.size >= 4) f[0] to f[3].lowercase() else null
        }.filter { it.second != "00:00:00:00:00:00" }
        val gwMac = arp.firstOrNull { it.first == gw }?.second ?: return
        if (sessionSsid != ap.ssid) { sessionSsid = ap.ssid; sessionGatewayMac = gwMac; return }
        if (sessionGatewayMac != null && sessionGatewayMac != gwMac) {
            app.events.report(Source.WIFI, Severity.HIGH, "arp_gateway_changed", "Usurpation de la passerelle (ARP)",
                "Sur « ${ap.ssid} », la passerelle $gw a changé d'adresse MAC ($sessionGatewayMac → $gwMac). " +
                    "Un appareil du réseau intercepte peut-être votre trafic.", target = gw)
        }
        val clones = arp.filter { it.second == gwMac && it.first != gw }.map { it.first }
        if (clones.isNotEmpty()) {
            app.events.report(Source.WIFI, Severity.HIGH, "arp_duplicate_mac", "Usurpation de la passerelle (ARP)",
                "Sur « ${ap.ssid} », ${clones.joinToString()} partage(nt) l'adresse MAC de la passerelle $gw.", target = gw)
        }
    }

    /** Classement de la robustesse des types de sécurité Wi-Fi (WifiInfo.SECURITY_TYPE_*). */
    private fun strength(t: Int) = when (t) {
        SEC_OPEN -> 0; SEC_WEP -> 1; SEC_OWE -> 2; SEC_PSK -> 3; SEC_EAP -> 4
        SEC_SAE -> 5; SEC_EAP_WPA3 -> 6; else -> -1
    }

    companion object {
        const val SEC_OPEN = 0; const val SEC_WEP = 1; const val SEC_PSK = 2; const val SEC_EAP = 3
        const val SEC_SAE = 4; const val SEC_EAP_WPA3 = 5; const val SEC_OWE = 6
    }
}
