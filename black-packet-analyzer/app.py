# ===================== BLACK =====================
# (IPv4 + IPv6 shown separately)
# =================================================

import threading, time, binascii
from flask import Flask, jsonify, render_template_string
from scapy.all import sniff, Ether, IP, IPv6, TCP, UDP, Raw
from scapy.arch.windows import get_windows_if_list
from collections import deque

app = Flask(__name__)

packets = deque(maxlen=500)
packet_store = {}
pkt_no = 0

# ---------------- PACKET DISSECTOR ---------------- #

def dissect_packet(pkt):
    tree = []

    if pkt.haslayer(Ether):
        eth = pkt[Ether]
        tree.append({
            "layer": "Ethernet II",
            "fields": {
                "Source MAC": eth.src,
                "Destination MAC": eth.dst,
                "Type": hex(eth.type)
            }
        })

    if pkt.haslayer(IP):
        ip = pkt[IP]
        tree.append({
            "layer": "IPv4",
            "fields": {
                "Source IP": ip.src,
                "Destination IP": ip.dst,
                "TTL": ip.ttl,
                "ID": ip.id,
                "Flags": str(ip.flags)
            }
        })

    if pkt.haslayer(IPv6):
        ip6 = pkt[IPv6]
        tree.append({
            "layer": "IPv6",
            "fields": {
                "Source IP": ip6.src,
                "Destination IP": ip6.dst,
                "Hop Limit": ip6.hlim
            }
        })

    if pkt.haslayer(TCP):
        tcp = pkt[TCP]
        tree.append({
            "layer": "TCP",
            "fields": {
                "Source Port": tcp.sport,
                "Destination Port": tcp.dport,
                "Sequence": tcp.seq,
                "Acknowledgment": tcp.ack,
                "Flags": str(tcp.flags),
                "Window": tcp.window
            }
        })

    if pkt.haslayer(UDP):
        udp = pkt[UDP]
        tree.append({
            "layer": "UDP",
            "fields": {
                "Source Port": udp.sport,
                "Destination Port": udp.dport,
                "Length": udp.len
            }
        })

    return tree


def format_hex(pkt):
    raw = bytes(pkt)
    hex_data = binascii.hexlify(raw).decode()
    lines = []
    for i in range(0, len(hex_data), 32):
        chunk = hex_data[i:i+32]
        ascii_chunk = "".join(
            chr(int(chunk[j:j+2], 16)) if 32 <= int(chunk[j:j+2], 16) <= 126 else "."
            for j in range(0, len(chunk), 2)
        )
        lines.append(f"{i//2:04x}  {chunk:<32}  {ascii_chunk}")
    return "\n".join(lines)

# ---------------- PACKET HANDLER ---------------- #

def packet_handler(pkt):
    global pkt_no
    pkt_no += 1

    ts = time.strftime("%H:%M:%S")
    proto = pkt.lastlayer().name

    ipv4 = "-"
    ipv6 = "-"

    if pkt.haslayer(IP):
        ipv4 = f"{pkt[IP].src} → {pkt[IP].dst}"

    if pkt.haslayer(IPv6):
        ipv6 = f"{pkt[IPv6].src} → {pkt[IPv6].dst}"

    entry = {
        "no": pkt_no,
        "time": ts,
        "ipv4": ipv4,
        "ipv6": ipv6,
        "proto": proto,
        "len": len(pkt),
        "info": pkt.summary()
    }

    packets.appendleft(entry)

    packet_store[pkt_no] = {
        "tree": dissect_packet(pkt),
        "hex": format_hex(pkt)
    }

# ---------------- WEB UI ---------------- #

HTML = """
<!DOCTYPE html>
<html>
<head>
<title>BLACK</title>
<style>
body { background:#000; color:#fff; font-family:Consolas; }
table { width:100%; border-collapse:collapse; font-size:12px; }
th,td { padding:6px; border-bottom:1px solid #222; }
th { background:#111; }
tr:hover { background:#222; cursor:pointer; }
.panel { border:1px solid #222; padding:8px; overflow:auto; }
.grid { display:grid; grid-template-rows:40% 30% 30%; height:95vh; gap:6px; }
pre { white-space:pre-wrap; color:#0f0; }
</style>

<script>
function loadPackets(){
 fetch('/packets').then(r=>r.json()).then(d=>{
   let h='';
   d.forEach(p=>{
     h+=`<tr onclick="selectPkt(${p.no})">
       <td>${p.no}</td>
       <td>${p.time}</td>
       <td>${p.ipv4}</td>
       <td>${p.ipv6}</td>
       <td>${p.proto}</td>
       <td>${p.len}</td>
       <td>${p.info}</td>
     </tr>`;
   });
   document.getElementById('plist').innerHTML=h;
 });
}

function selectPkt(n){
 fetch('/packet/'+n).then(r=>r.json()).then(d=>{
   let t='';
   d.tree.forEach(l=>{
     t+=`<b>${l.layer}</b><br>`;
     for (const k in l.fields){
       t+=`&nbsp;&nbsp;${k}: ${l.fields[k]}<br>`;
     }
   });
   document.getElementById('details').innerHTML=t;
   document.getElementById('hex').innerText=d.hex;
 });
}

setInterval(loadPackets,1000);
</script>
</head>

<body>
<h3>BLACK</h3>

<div class="grid">
 <div class="panel">
  <table>
   <thead>
    <tr>
      <th>No</th>
      <th>Time</th>
      <th>IPv4</th>
      <th>IPv6</th>
      <th>Proto</th>
      <th>Len</th>
      <th>Info</th>
    </tr>
   </thead>
   <tbody id="plist"></tbody>
  </table>
 </div>

 <div class="panel" id="details"></div>
 <div class="panel"><pre id="hex"></pre></div>
</div>
</body>
</html>
"""

@app.route('/')
def home():
    return render_template_string(HTML)

@app.route('/packets')
def get_packets():
    return jsonify(list(packets))

@app.route('/packet/<int:n>')
def get_packet(n):
    return jsonify(packet_store.get(n, {}))

# ---------------- MAIN ---------------- #

if __name__ == "__main__":
    ifaces = get_windows_if_list()
    for i, f in enumerate(ifaces):
        print(f"[{i}] {f['name']}")

    idx = int(input("Select interface: "))
    iface = ifaces[idx]['name']

    threading.Thread(
        target=lambda: sniff(iface=iface, prn=packet_handler, store=False),
        daemon=True
    ).start()

    app.run(port=5000)
