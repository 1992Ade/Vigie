package app.vigie.data

import androidx.room.Dao
import androidx.room.Insert
import androidx.room.OnConflictStrategy
import androidx.room.Query
import androidx.room.Upsert
import kotlinx.coroutines.flow.Flow

@Dao
interface EventDao {
    @Insert
    suspend fun insert(e: Event): Long

    @Query("SELECT * FROM events WHERE severity >= :minSeverity ORDER BY ts DESC LIMIT :limit")
    fun observe(minSeverity: Severity, limit: Int = 500): Flow<List<Event>>

    @Query("SELECT * FROM events ORDER BY ts ASC")
    suspend fun all(): List<Event>

    /** Dernier événement pour une règle et une cible : sert à éviter les alertes en rafale. */
    @Query("SELECT MAX(ts) FROM events WHERE rule = :rule AND IFNULL(target,'') = :target AND IFNULL(pkg,'') = :pkg")
    suspend fun lastTs(rule: String, target: String, pkg: String): Long?

    @Query("SELECT COUNT(*) FROM events WHERE severity >= :min AND acknowledged = 0")
    fun unacknowledgedCount(min: Severity): Flow<Int>

    @Query("UPDATE events SET acknowledged = 1")
    suspend fun acknowledgeAll()

    @Query("DELETE FROM events WHERE ts < :before")
    suspend fun purgeBefore(before: Long)
}

@Dao
interface BaselineDao {
    @Query("SELECT * FROM baseline WHERE `key` = :key")
    suspend fun get(key: String): BaselineEntry?

    @Upsert
    suspend fun put(e: BaselineEntry)

    @Query("DELETE FROM baseline")
    suspend fun clear()
}

@Dao
interface WifiDao {
    @Query("SELECT * FROM known_ap WHERE ssid = :ssid")
    suspend fun forSsid(ssid: String): List<KnownAccessPoint>

    @Upsert
    suspend fun put(ap: KnownAccessPoint)
}

@Dao
interface BlockDao {
    @Query("SELECT domain FROM blocked_domain")
    suspend fun allDomains(): List<String>

    @Insert(onConflict = OnConflictStrategy.IGNORE)
    suspend fun add(d: BlockedDomain)

    @Query("DELETE FROM blocked_domain WHERE domain = :domain")
    suspend fun remove(domain: String)

    @Query("SELECT * FROM blocked_domain ORDER BY added DESC")
    fun observe(): Flow<List<BlockedDomain>>
}
