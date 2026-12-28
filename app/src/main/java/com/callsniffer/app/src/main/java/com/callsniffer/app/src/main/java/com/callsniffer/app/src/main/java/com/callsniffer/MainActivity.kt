package com.callsniffer

import android.Manifest
import android.content.Intent
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.view.*
import android.widget.*
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AppCompatActivity
import androidx.recyclerview.widget.LinearLayoutManager
import androidx.recyclerview.widget.RecyclerView

class MainActivity : AppCompatActivity() {
    private lateinit var adapter: PeerAdapter
    private lateinit var toggleBtn: Button
    private lateinit var statusTv: TextView

    private val consent = registerForActivityResult(ActivityResultContracts.StartActivityForResult()) { r ->
        if (r.resultCode == RESULT_OK) launch() else updateUi(false)
    }
    private val notif = registerForActivityResult(ActivityResultContracts.RequestPermission()) { prepare() }

    override fun onCreate(s: Bundle?) {
        super.onCreate(s)
        setContentView(R.layout.activity_main)
        toggleBtn = findViewById(R.id.toggleBtn)
        statusTv = findViewById(R.id.statusTv)
        val rv = findViewById<RecyclerView>(R.id.recycler)
        rv.layoutManager = LinearLayoutManager(this)
        adapter = PeerAdapter(); rv.adapter = adapter
        PeerStore.addListener { runOnUiThread { adapter.notifyDataSetChanged() } }
        toggleBtn.setOnClickListener {
            if (SnifferService.isRunning) {
                startService(Intent(this, SnifferService::class.java).setAction("STOP"))
                updateUi(false)
            } else {
                if (Build.VERSION.SDK_INT >= 33) notif.launch(Manifest.permission.POST_NOTIFICATIONS)
                else prepare()
            }
        }
        updateUi(SnifferService.isRunning)
    }

    private fun prepare() {
        val i = VpnService.prepare(this)
        if (i != null) consent.launch(i) else launch()
    }
    private fun launch() {
        startForegroundService(Intent(this, SnifferService::class.java))
        updateUi(true)
    }
    private fun updateUi(r: Boolean) {
        toggleBtn.text = if (r) "إيقاف" else "تشغيل VPN"
        statusTv.text = if (r) "يعمل" else "متوقف"
    }
}

class PeerAdapter : RecyclerView.Adapter<PeerAdapter.VH>() {
    class VH(v: View) : RecyclerView.ViewHolder(v) {
        val ip: TextView = v.findViewById(R.id.tvIp)
        val proto: TextView = v.findViewById(R.id.tvProto)
        val flow: TextView = v.findViewById(R.id.tvFlow)
    }
    override fun onCreateViewHolder(p: ViewGroup, t: Int): VH =
        VH(LayoutInflater.from(p.context).inflate(R.layout.item_peer, p, false))
    override fun onBindViewHolder(h: VH, pos: Int) {
        val peer = PeerStore.all()[pos]
        h.ip.text = "${peer.ip}:${peer.port}"
        h.proto.text = "${peer.protocol} · ${PeerStore.formatTime(peer.timestamp)}"
        h.flow.text = peer.flow
    }
    override fun getItemCount() = PeerStore.all().size
}
