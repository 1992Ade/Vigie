package app.vigie.ioc

import android.content.Context
import app.vigie.VigieApp
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.File
import java.net.HttpURLConnection
import java.net.URL

/**
 * Indicateurs de compromission publiés par Amnesty, Citizen Lab, etc.
 * Source : l'index officiel de MVT (mvt-project/mvt-indicators/indicators.yaml),
 * qui pointe vers des fichiers STIX2 hébergés sur GitHub.
 * Types retenus : domaines, IP, identifiants d'apps, certificats de signature, noms de processus.
 */
class IocRepository(private val ctx: Context) {

    data class Ioc(val value: String, val campaign: String)

    /** Un index par type : valeur -> campagne. Lettre = préfixe dans le cache. */
    enum class Kind(val letter: String) { DOMAIN("d"), IP("i"), APP("a"), CERT("c"), PROCESS("p") }

    @Volatile private var tables: Map<Kind, Map<String, String>> = emptyMap()

    private val cacheFile get() = File(ctx.filesDir, "iocs.tsv")

    val size get() = tables.values.sumOf { it.size }

    /** Domaine exact ou n'importe lequel de ses domaines parents (a.b.evil.com -> evil.com). */
    fun matchDomain(name: String): Ioc? {
        val domains = tables[Kind.DOMAIN] ?: return null
        var d = name.lowercase().trimEnd('.')
        while (true) {
            domains[d]?.let { return Ioc(d, it) }
            val i = d.indexOf('.')
            if (i < 0 || d.indexOf('.', i + 1) < 0) return null   // on s'arrête au domaine de 2e niveau
            d = d.substring(i + 1)
        }
    }

    fun matchIp(ip: String): Ioc? = tables[Kind.IP]?.get(ip)?.let { Ioc(ip, it) }
    fun matchApp(pkg: String): Ioc? = tables[Kind.APP]?.get(pkg)?.let { Ioc(pkg, it) }
    /** Empreinte de certificat en hexadécimal minuscule (SHA-1 ou SHA-256). */
    fun matchCert(hex: String): Ioc? = tables[Kind.CERT]?.get(hex.lowercase())?.let { Ioc(hex, it) }
    fun matchProcess(name: String): Ioc? = tables[Kind.PROCESS]?.get(name)?.let { Ioc(name, it) }

    suspend fun loadCached() = withContext(Dispatchers.IO) {
        if (!cacheFile.exists()) return@withContext
        val t = Kind.entries.associateWith { HashMap<String, String>() }
        val byLetter = Kind.entries.associateBy { it.letter }
        cacheFile.forEachLine { line ->
            val parts = line.split('\t')
            if (parts.size == 3) byLetter[parts[0]]?.let { t.getValue(it)[parts[1]] = parts[2] }
        }
        tables = t
    }

    suspend fun refresh() = withContext(Dispatchers.IO) {
        val index = http(INDEX_URL)
        val sources = IndicatorIndex.parse(index)
        val t = Kind.entries.associateWith { HashMap<String, String>() }
        for (src in sources) {
            val body = runCatching { http(src.rawUrl) }.getOrNull() ?: continue
            Stix.extract(body).forEach { (type, value) ->
                val kind = when (type) {
                    "domain-name:value" -> Kind.DOMAIN
                    "ipv4-addr:value", "ipv6-addr:value" -> Kind.IP
                    "app:id" -> Kind.APP
                    "app:cert.sha1", "app:cert.sha256" -> Kind.CERT
                    "process:name" -> Kind.PROCESS
                    "url:value" -> Stix.hostOf(value)?.let { if (Stix.isIp(it)) Kind.IP else Kind.DOMAIN }
                    else -> null
                } ?: return@forEach
                val raw = if (type == "url:value") Stix.hostOf(value)!! else value
                val v = when (kind) { Kind.DOMAIN, Kind.CERT -> raw.lowercase(); else -> raw }
                t.getValue(kind)[v] = src.name
            }
        }
        if (t.values.all { it.isEmpty() }) error("aucun indicateur récupéré")
        val tmp = File(cacheFile.path + ".tmp")
        tmp.bufferedWriter().use { w ->
            t.forEach { (kind, m) -> m.forEach { (k, v) -> w.write("${kind.letter}\t$k\t${v.replace('\t', ' ')}\n") } }
        }
        tmp.renameTo(cacheFile)
        tables = t
        val prefs = (ctx.applicationContext as VigieApp).prefs
        prefs.iocLastUpdate = System.currentTimeMillis()
        prefs.iocCount = t.values.sumOf { it.size }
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
            // Nouvelle entrée : « - » seul, ou « - type: … » sur la même ligne. Chaque entrée a un « type ».
            if (line == "-") { flush(); continue }
            val body = line.removePrefix("- ")
            val kv = body.split(":", limit = 2)
            if (kv.size != 2) continue
            val k = kv[0].trim()
            val v = kv[1].trim().trim('"', '\'')
            when (k) {
                "type" -> { flush(); name = "" }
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
    /** Motifs STIX2 du type [domain-name:value = 'x'] ou [app:cert.sha1 = 'x'] : (type:propriété, valeur). */
    private val PATTERN = Regex("""([a-z0-9-]+:[a-z0-9_.]+)\s*=\s*\\?'([^'\\]+)\\?'""")

    fun extract(json: String): Sequence<Pair<String, String>> =
        PATTERN.findAll(json).map { it.groupValues[1] to it.groupValues[2] }

    fun hostOf(url: String): String? =
        runCatching { URL(if (url.contains("://")) url else "http://$url").host }.getOrNull()?.takeIf { it.isNotEmpty() }

    fun isIp(s: String) = s.matches(Regex("""^\d{1,3}(\.\d{1,3}){3}$""")) || s.contains(':')
}
