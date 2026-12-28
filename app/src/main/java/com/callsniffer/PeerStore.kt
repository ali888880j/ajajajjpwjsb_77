package com.callsniffer

import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.concurrent.CopyOnWriteArrayList

data class Peer(
    val ip: String, val port: Int, val protocol: String,
    val flow: String, val timestamp: Long
)

object PeerStore {
    private val peers = CopyOnWriteArrayList<Peer>()
    private val seen = HashSet<String>()
    private val listeners = CopyOnWriteArrayList<(Peer) -> Unit>()
    private val fmt = SimpleDateFormat("HH:mm:ss", Locale.US)

    fun add(peer: Peer) {
        val key = "${peer.ip}:${peer.port}:${peer.protocol}"
        if (seen.add(key)) {
            peers.add(peer)
            listeners.forEach { it(peer) }
        }
    }
    fun all(): List<Peer> = peers.toList()
    fun addListener(l: (Peer) -> Unit) { listeners.add(l) }
    fun formatTime(ts: Long): String = fmt.format(Date(ts))
}
