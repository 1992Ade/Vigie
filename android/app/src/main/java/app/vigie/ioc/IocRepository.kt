package app.vigie.ioc

import android.content.Context
import app.vigie.VigieApp
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.File
import java.net.HttpURLConnection
import java.net.URL

/**
 * Indicateurs de compromission (domaines, IP) publiés par Amnesty, Citizen Lab, etc.
 * Source : l'index officiel de MVT (mvt-project/mvt-indicators/indicators.yaml),
 * qui pointe vers des fichiers STIX2 hébergés sur GitHub.
 */
class IocRepository(private val ctx: Context) {

    data class Ioc(val value: String, val campaign: String)

    @Volatile private var domains: Map<String, String> = emptyMap()   // domaine -> campagne
    @Volatile private var ips: Map<String, String> = emptyMap()       // ip -> campagne

    private val cacheFile get() = File(ctx.filesDir, "iocs.tsv")

    val size get() = domains.size + ips.size

    /** Domaine exact ou n'importe lequel de ses domaines parents (a.b.evil.com -> evil.com). */
    fun matchDomain(name: String): Ioc? {
        var d = name.lowercase().trimEnd('.')
        while (true) {
            domains[d]?.let { return Ioc(d, it) }
            val i = d.indexOf('.')
            if (i < 0 || d.indexOf('.', i + 1) < 0) return null   // on s'arrête au domaine de 2e niveau
            d = d.substring(i + 1)
        }
    }

    fun matchIp(ip: String): Ioc? = ips[ip]?.let { Ioc(ip, it) }

    suspend fun loadCached() = withContext(Dispatchers.IO) {
        if (!cacheFile.exists()) return@withContext
        val d = HashMap<String, String>(); val i = HashMap<String, String>()
        cacheFile.forEachLine { line ->
            val parts = line.split('\t')
            if (parts.size == 3) (if (parts[0] == "d") d else i)[parts[1]] = parts[2]
        }
        domains = d; ips = i
    }

    suspend fun refresh() = withContext(Dispatchers.IO) {
        val index = http(INDEX_URL)
        val sources = IndicatorIndex.parse(index)
        val d = HashMap<String, String>(); val i = HashMap<String, String>()
        for (src in sources) {
            val body = runCatching { http(src.rawUrl) }.getOrNull() ?: continue
            Stix.extract(body).forEach { (type, value) ->
                when (type) {
                    "domain-name" -> d[value.lowercase()] = src.name
                    "ipv4-addr", "ipv6-addr" -> i[value] = src.name
                    "url" -> Stix.hostOf(value)?.let { h ->
                        if (Stix.isIp(h)) i[h] = src.name else d[h.lowercase()] = src.name
                    }
                }
            }
        }
        if (d.isEmpty() && i.isEmpty()) error("aucun indicateur récupéré")
        val tmp = File(cacheFile.path + ".tmp")
        tmp.bufferedWriter().use { w ->
            d.forEach { (k, v) -> w.write("d\t$k\t${v.replace('\t', ' ')}\n") }
            i.forEach { (k, v) -> w.write("i\t$k\t${v.replace('\t', ' ')}\n") }
        }
        tmp.renameTo(cacheFile)
        domains = d; ips = i
        val prefs = (ctx.applicationContext as VigieApp).prefs
        prefs.iocLastUpdate = System.currentTimeMillis()
        prefs.iocCount = d.size + i.size
    }

    private fun http(url: String): String {
        val c = URL(url).openConnection() as HttpURLConnection
        c.connectTimeout = 15_000; c.readTimeout = 30_000
        c.setRequestProperty("User-Agent", "Vigie")
        try {
            require(c.responseCode == 200) { "HTTP ${c.responseCode} pour $url" }
            return c.inputStream.bufferedReader().readText()
        } finally { c.disconnect() }
    }

    companion object {
        const val INDEX_URL = "https://raw.githubusercontent.com/mvt-project/mvt-indicators/main/indicators.yaml"
    }
}

/** Lecture minimale de indicators.yaml (entrées « github: owner/repo/branch/path »). */
object IndicatorIndex {
    data class Source(val name: String, val rawUrl: String)

    fun parse(yaml: String): List<Source> {
        val out = mutableListOf<Source>()
        var name = ""; var owner = ""; var repo = ""; var branch = "main"; var path = ""
        fun flush() {
            if (owner.isNotEmpty() && repo.isNotEmpty() && path.isNotEmpty())
                out += Source(name.ifEmpty { path }, "https://raw.githubusercontent.com/$owner/$repo/$branch/$path")
            owner = ""; repo = ""; path = ""; branch = "main"
        }
        for (raw in yaml.lines()) {
            val line = raw.trim()
            if (line.startsWith("- ") && (line.contains("type:") || line.contains("name:"))) flush()
            val kv = line.removePrefix("- ").split(":", limit = 2)
            if (kv.size != 2) continue
            val v = kv[1].trim().trim('"', '\'')
            when (kv[0].trim()) {
                "name" -> if (owner.isEmpty() && path.isEmpty()) name = v
                "owner" -> owner = v
                "repo" -> repo = v
                "branch" -> branch = v
                "path" -> path = v
            }
        }
        flush()
        return out.distinctBy { it.rawUrl }
    }
}

/** Extraction des motifs STIX2 du type [domain-name:value = 'x']. */
object Stix {
    private val PATTERN = Regex("""(domain-name|ipv4-addr|ipv6-addr|url):value\s*=\s*\\?'([^'\\]+)\\?'""")

    fun extract(json: String): Sequence<Pair<String, String>> =
        PATTERN.findAll(json).map { it.groupValues[1] to it.groupValues[2] }

    fun hostOf(url: String): String? =
        runCatching { URL(if (url.contains("://")) url else "http://$url").host }.getOrNull()?.takeIf { it.isNotEmpty() }

    fun isIp(s: String) = s.matches(Regex("""^\d{1,3}(\.\d{1,3}){3}$""")) || s.contains(':')
}
