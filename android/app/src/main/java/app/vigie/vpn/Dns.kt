package app.vigie.vpn

import java.net.InetAddress
import java.util.Collections

/** Lecture/écriture minimale de paquets IPv4/UDP/DNS (aucune dépendance externe). */
object Packets {
    class UdpPacket(
        val src: ByteArray, val dst: ByteArray,
        val srcPort: Int, val dstPort: Int,
        val payload: ByteArray,
    )

    fun parseUdp4(buf: ByteArray, len: Int): UdpPacket? {
        if (len < 28) return null
        val version = (buf[0].toInt() ushr 4) and 0xF
        if (version != 4) return null
        val ihl = (buf[0].toInt() and 0xF) * 4
        if (buf[9].toInt() != 17 || len < ihl + 8) return null          // 17 = UDP
        val totalLen = u16(buf, 2).coerceAtMost(len)
        val sp = u16(buf, ihl); val dp = u16(buf, ihl + 2)
        val udpLen = u16(buf, ihl + 4)
        val payloadLen = (udpLen - 8).coerceAtMost(totalLen - ihl - 8)
        if (payloadLen <= 0) return null
        return UdpPacket(
            buf.copyOfRange(12, 16), buf.copyOfRange(16, 20), sp, dp,
            buf.copyOfRange(ihl + 8, ihl + 8 + payloadLen),
        )
    }

    /** Construit la réponse IPv4/UDP en inversant source et destination de la requête. */
    fun buildUdp4Reply(q: UdpPacket, payload: ByteArray): ByteArray {
        val total = 20 + 8 + payload.size
        val p = ByteArray(total)
        p[0] = 0x45; put16(p, 2, total); p[6] = 0x40 /* DF */; p[8] = 64; p[9] = 17
        q.dst.copyInto(p, 12); q.src.copyInto(p, 16)
        put16(p, 10, checksum(p, 0, 20))
        put16(p, 20, q.dstPort); put16(p, 22, q.srcPort); put16(p, 24, 8 + payload.size)
        // Somme de contrôle UDP à 0 : autorisée en IPv4.
        payload.copyInto(p, 28)
        return p
    }

    fun u16(b: ByteArray, o: Int) = ((b[o].toInt() and 0xFF) shl 8) or (b[o + 1].toInt() and 0xFF)
    private fun put16(b: ByteArray, o: Int, v: Int) { b[o] = (v ushr 8).toByte(); b[o + 1] = v.toByte() }
    private fun checksum(b: ByteArray, off: Int, len: Int): Int {
        var sum = 0L
        var i = off
        while (i < off + len) { sum += u16(b, i); i += 2 }
        while (sum ushr 16 != 0L) sum = (sum and 0xFFFF) + (sum ushr 16)
        return (sum.inv() and 0xFFFF).toInt()
    }
}

object DnsMessage {
    data class Question(val name: String, val qtype: Int, val endOffset: Int)

    fun question(msg: ByteArray): Question? {
        if (msg.size < 12 || Packets.u16(msg, 4) < 1) return null
        val (name, end) = readName(msg, 12) ?: return null
        if (end + 4 > msg.size) return null
        return Question(name, Packets.u16(msg, end), end + 4)
    }

    /** Réponse NXDOMAIN : en-tête modifié + section question d'origine, rien d'autre. */
    fun nxdomain(query: ByteArray, q: Question): ByteArray {
        val r = query.copyOfRange(0, q.endOffset)
        r[2] = (0x80 or (query[2].toInt() and 0x01)).toByte()  // QR=1, conserve RD
        r[3] = 0x83.toByte()                                     // RA=1, RCODE=3
        for (i in 6..11) r[i] = 0                                // AN/NS/AR = 0
        return r
    }

    /** Adresses A/AAAA de la réponse : alimentent le cache IP -> domaine. */
    fun answerAddresses(msg: ByteArray): List<String> {
        val out = mutableListOf<String>()
        runCatching {
            val qd = Packets.u16(msg, 4); val an = Packets.u16(msg, 6)
            var o = 12
            repeat(qd) { o = (readName(msg, o) ?: return out).second + 4 }
            repeat(an) {
                o = (readName(msg, o) ?: return out).second
                val type = Packets.u16(msg, o); val rdLen = Packets.u16(msg, o + 8)
                val rd = o + 10
                if (type == 1 && rdLen == 4) out += InetAddress.getByAddress(msg.copyOfRange(rd, rd + 4)).hostAddress!!
                if (type == 28 && rdLen == 16) out += InetAddress.getByAddress(msg.copyOfRange(rd, rd + 16)).hostAddress!!
                o = rd + rdLen
            }
        }
        return out
    }

    /** Lit un nom DNS (avec compression). Renvoie le nom et l'offset juste après lui. */
    private fun readName(msg: ByteArray, start: Int): Pair<String, Int>? {
        val sb = StringBuilder()
        var o = start; var end = -1; var jumps = 0
        while (o < msg.size) {
            val len = msg[o].toInt() and 0xFF
            when {
                len == 0 -> { if (end < 0) end = o + 1; return sb.toString().trimEnd('.') to end }
                len and 0xC0 == 0xC0 -> {
                    if (o + 1 >= msg.size || ++jumps > 10) return null
                    if (end < 0) end = o + 2
                    o = ((len and 0x3F) shl 8) or (msg[o + 1].toInt() and 0xFF)
                }
                else -> {
                    if (o + 1 + len > msg.size) return null
                    sb.append(String(msg, o + 1, len, Charsets.US_ASCII)).append('.')
                    o += 1 + len
                }
            }
        }
        return null
    }
}

/** Correspondance IP -> dernier domaine résolu, partagée avec le moniteur de connexions. */
object DnsCache {
    private const val MAX = 5000
    private val map = Collections.synchronizedMap(object : LinkedHashMap<String, String>(256, 0.75f, true) {
        override fun removeEldestEntry(e: MutableMap.MutableEntry<String, String>) = size > MAX
    })
    @Volatile var active = false

    fun put(ip: String, domain: String) { map[ip] = domain }
    fun domainFor(ip: String): String? = map[ip]
}
