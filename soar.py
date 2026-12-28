"""Layer 5: respons otomatis (SIMULASI, tidak menjalankan iptables).
  python soar.py --ikuti      proses alert secara langsung saat replay berjalan
  python soar.py              proses alerts.jsonl yang sudah ada
  python soar.py --setujui IP analis menyetujui blokir
"""
import argparse, ipaddress, json, time
from datetime import datetime, timezone

WHITELIST = {"192.168.10.1", "192.168.10.3", "192.168.10.50"}
TTL = 300  # detik

p = argparse.ArgumentParser()
p.add_argument("--ikuti", action="store_true")
p.add_argument("--setujui")
args = p.parse_args()

aktif, antrean = {}, set()

def catat(tindakan, ip, **info):
    baris = {"waktu": datetime.now(timezone.utc).isoformat(), "tindakan": tindakan, "ip": ip, **info}
    with open("tindakan.jsonl", "a") as f:
        f.write(json.dumps(baris) + "\n")
    print(tindakan, ip, info)

def blokir(ip, oleh, **info):
    ipaddress.ip_address(ip)  # tolak input yang bukan IP
    if ip in WHITELIST:
        return catat("DITOLAK_WHITELIST", ip)
    if time.time() < aktif.get(ip, 0):
        return                 # masih diblokir
    aktif[ip] = time.time() + TTL
    catat("BLOKIR_SIMULASI", ip, oleh=oleh, ttl=TTL,
          perintah=f"iptables -I INPUT -s {ip} -j DROP", **info)

def proses(a):
    ip = a.get("target_ip")
    if a["action"] == "block" and ip:
        jeda = time.time() - datetime.fromisoformat(a["timestamp"]).timestamp()
        info = {"event_id": a["event_id"]}
        if args.ikuti:
            info["waktu_respons_dtk"] = round(jeda, 4)
        blokir(ip, "otomatis", **info)
    elif a["action"] == "escalate":
        kunci = ip or f"{a.get('src_ip')}->{a.get('dst_ip')}"
        if kunci not in antrean:
            antrean.add(kunci)
            catat("MENUNGGU_ANALIS", kunci, skor=a["threat_score"], event_id=a["event_id"])

if args.setujui:
    blokir(args.setujui, "analis")
else:
    with open("alerts.jsonl", "a+") as f:
        f.seek(0, 2 if args.ikuti else 0)
        sisa = ""
        try:
            while True:
                sisa += f.readline()
                if sisa.endswith("\n"):
                    proses(json.loads(sisa))
                    sisa = ""
                elif args.ikuti:
                    time.sleep(0.05)
                else:
                    break
        except KeyboardInterrupt:
            pass
