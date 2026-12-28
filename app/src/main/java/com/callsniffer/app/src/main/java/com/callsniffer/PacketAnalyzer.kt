package com.callsniffer

import java.net.InetAddress
import java.nio.ByteBuffer
import java.nio.ByteOrder

object PacketAnalyzer {
    private val SIP_IP_RE = Regex("""c=IN IP4 (\d{1,3}(?:\.\d{1,3}){3})""")
    private val SIP_HDR_RE = Regex("""(?:From|To|Contact|Via):[^\r\n]*?(?:sip:|@)(\d{1,3}(?:\.\d{1,3}){3})""")

    fun analyze(packet: ByteArray, length: Int) {
        if (length < 20) return
        if (((packet[0].toInt() ushr 4) and 0x0F) != 4) return
        val ihl = (packet[0].toInt() and 0x0F) * 4
        if (ihl < 20 || length < ihl) return
        val proto = packet[9].toInt() and 0xFF
        val srcIp = ipStr(packet, 12)
        val dstIp = ipStr(packet, 16)
        when (proto) {
            17 -> analyzeUdp(packet, ihl, length - ihl, srcIp, dstIp)
            6 -> analyzeTcp(packet, ihl, length - ihl, srcIp, dstIp)
        }
    }

    private fun analyzeUdp(p: ByteArray, off: Int, len: Int, srcIp: String, dstIp: String) {
        if (len < 8) return
        val sport = ((p[off].toInt() and 0xFF) shl 8) or (p[off+1].toInt() and 0xFF)
        val dport = ((p[off+2].toInt() and 0xFF) shl 8) or (p[off+3].toInt() and 0xFF)
        val ulen = ((p[off+4].toInt() and 0xFF) shl 8) or (p[off+5].toInt() and 0xFF)
        val dlen = (ulen - 8).coerceAtMost(len - 8)
        if (dlen <= 0) return
        val payload = p.copyOfRange(off+8, off+8+dlen)
        parseStun(payload)?.forEach { (ip, port) ->
            PeerStore.add(Peer(ip, port, "STUN", "$srcIp->$dstIp", System.currentTimeMillis()))
        }
        if (sport in 5060..5062 || dport in 5060..5062) {
            extractSip(payload).forEach { ip ->
                PeerStore.add(Peer(ip, dport, "SIP", "$srcIp->$dstIp", System.currentTimeMillis()))
            }
        }
        if (isRtp(payload) && (sport in 10000..60000 || dport in 10000..60000)) {
            val ssrc = ByteBuffer.wrap(payload, 8, 4).order(ByteOrder.BIG_ENDIAN).int
            PeerStore.add(Peer(dstIp, dport, "RTP", "$srcIp:$sport->$dstIp:$dport ssrc=${"%08x".format(ssrc)}", System.currentTimeMillis()))
        }
    }

    private fun analyzeTcp(p: ByteArray, off: Int, len: Int, srcIp: String, dstIp: String) {
        if (len < 20) return
        val sport = ((p[off].toInt() and 0xFF) shl 8) or (p[off+1].toInt() and 0xFF)
        val dport = ((p[off+2].toInt() and 0xFF) shl 8) or (p[off+3].toInt() and 0xFF)
        val doff = ((p[off+12].toInt() ushr 4) and 0x0F) * 4
        if (doff < 20 || len <= doff) return
        val payload = p.copyOfRange(off+doff, off+len)
        if (sport in 5060..5062 || dport in 5060..5062) {
            extractSip(payload).forEach { ip ->
                PeerStore.add(Peer(ip, dport, "SIP/TCP", "$srcIp->$dstIp", System.currentTimeMillis()))
            }
        }
    }

    private fun parseStun(p: ByteArray): List<Pair<String,Int>>? {
        if (p.size < 20) return null
        if (p[4] != 0x21.toByte() || p[5] != 0x12.toByte() || p[6] != 0xA4.toByte() || p[7] != 0x42.toByte()) return null
        val msgLen = ((p[2].toInt() and 0xFF) shl 8) or (p[3].toInt() and 0xFF)
        var pos = 20; val end = minOf(p.size, 20 + msgLen)
        val out = ArrayList<Pair<String,Int>>()
        while (pos + 4 <= end) {
            val at = ((p[pos].toInt() and 0xFF) shl 8) or (p[pos+1].toInt() and 0xFF)
            val al = ((p[pos+2].toInt() and 0xFF) shl 8) or (p[pos+3].toInt() and 0xFF)
            val vs = pos + 4
            if (vs + al > p.size) break
            if ((at == 0x0020 || at == 0x0001) && al >= 8) {
                val family = p[vs+1].toInt() and 0xFF
                var port = ((p[vs+2].toInt() and 0xFF) shl 8) or (p[vs+3].toInt() and 0xFF)
                if (family == 0x01) {
                    var ipInt = ByteBuffer.wrap(p, vs+4, 4).order(ByteOrder.BIG_ENDIAN).int
                    if (at == 0x0020) { ipInt = ipInt xor 0x2112A442; port = port xor 0x2112 }
                    val ip = InetAddress.getByAddress(ByteBuffer.allocate(4).order(ByteOrder.BIG_ENDIAN).putInt(ipInt).array()).hostAddress
                    if (ip != null) out.add(ip to port)
                }
            }
            pos = vs + ((al + 3) and 3.inv())
        }
        return out.ifEmpty { null }
    }

    private fun extractSip(payload: ByteArray): Set<String> {
        val text = String(payload, Charsets.ISO_8859_1)
        if (!text.contains("sip:", true) && !text.startsWith("INVITE") && !text.startsWith("SIP/2.0")) return emptySet()
        val out = HashSet<String>()
        SIP_IP_RE.findAll(text).forEach { out.add(it.groupValues[1]) }
        SIP_HDR_RE.findAll(text).forEach { out.add(it.groupValues[1]) }
        return out
    }

    private fun isRtp(p: ByteArray) = p.size >= 12 && ((p[0].toInt() ushr 6) and 3) == 2
    private fun ipStr(p: ByteArray, off: Int) =
        "${p[off].toInt() and 0xFF}.${p[off+1].toInt() and 0xFF}.${p[off+2].toInt() and 0xFF}.${p[off+3].toInt() and 0xFF}"
}
