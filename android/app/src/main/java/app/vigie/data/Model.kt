package app.vigie.data

import androidx.room.Entity
import androidx.room.Index
import androidx.room.PrimaryKey
import kotlinx.serialization.Serializable

/** Gravité d'un événement. L'ordre compte : il sert aux seuils de réaction. */
enum class Severity { INFO, LOW, MEDIUM, HIGH, CRITICAL }

/** Module à l'origine d'un événement. */
enum class Source { DNS, NETWORK, WIFI, SENSOR, INTEGRITY, CRASH, RESPONSE, SYSTEM }

@Serializable
@Entity(tableName = "events", indices = [Index("ts"), Index("severity")])
data class Event(
    @PrimaryKey(autoGenerate = true) val id: Long = 0,
    val ts: Long = System.currentTimeMillis(),
    val source: Source,
    val severity: Severity,
    /** Clé stable de la règle, pour dédoublonner et configurer les réactions. */
    val rule: String,
    val title: String,
    val detail: String = "",
    /** Paquet concerné, s'il y en a un. */
    val pkg: String? = null,
    /** Domaine ou IP concerné, s'il y en a un. */
    val target: String? = null,
    val acknowledged: Boolean = false,
)

/** Valeur de référence (empreinte d'un état du système) pour la détection de différences. */
@Entity(tableName = "baseline")
data class BaselineEntry(
    @PrimaryKey val key: String,
    val value: String,
    val updated: Long = System.currentTimeMillis(),
)

/** Point d'accès Wi-Fi déjà vu : sert à repérer les faux points d'accès. */
@Entity(tableName = "known_ap", primaryKeys = ["ssid", "bssid"])
data class KnownAccessPoint(
    val ssid: String,
    val bssid: String,
    val security: String,
    val firstSeen: Long = System.currentTimeMillis(),
    val lastSeen: Long = System.currentTimeMillis(),
)

/** Domaine bloqué manuellement ou par réaction automatique. */
@Entity(tableName = "blocked_domain")
data class BlockedDomain(
    @PrimaryKey val domain: String,
    val reason: String,
    val added: Long = System.currentTimeMillis(),
)
