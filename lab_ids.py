"""IDS/IPS lab untuk VM target yang TERISOLASI. Jalankan dengan sudo.
  sudo python3 lab_ids.py rekam --ip IP_TARGET --iface IFACE --label BENIGN --detik 180
  python3 lab_ids.py latih
  sudo python3 lab_ids.py jaga --ip IP_TARGET --iface IFACE
"""
import argparse, collections, csv, os, subprocess, threading, time
import numpy as np

FITUR = ["paket", "byte", "rata_panjang", "syn", "rasio_syn", "port_unik"]
JENDELA, LANGKAH, JEDA_EPISODE, TTL = 1.0, 0.5, 3.0, 30
buf = collections.defaultdict(collections.deque)
mulai_episode, terakhir = {}, {}
kunci = threading.Lock()

def catat_paket(t, src, panjang, syn, port):
    with kunci:
        if t - terakhir.get(src, 0) > JEDA_EPISODE:
            mulai_episode[src] = t
        terakhir[src] = t
        buf[src].append((t, panjang, syn, port))

def ambil_fitur(sekarang):
    hasil = {}
    with kunci:
        for src, q in buf.items():
            while q and q[0][0] < sekarang - JENDELA:
                q.popleft()
            if q:
                n = len(q); b = sum(x[1] for x in q); s = sum(x[2] for x in q)
                hasil[src] = [n, b, b / n, s, s / n, len({x[3] for x in q})]
    return hasil

def sniffer(ip, iface):
    from scapy.all import AsyncSniffer, IP, TCP, UDP
    def baca(p):
        if IP in p and p[IP].dst == ip:
            l4 = p[TCP] if TCP in p else p[UDP] if UDP in p else None
            syn = int(TCP in p and p[TCP].flags == "S")
            catat_paket(float(p.time), p[IP].src, len(p), syn, l4.dport if l4 else 0)
    s = AsyncSniffer(iface=iface, filter=f"ip and dst host {ip}", prn=baca, store=False)
    s.start()
    return s

def iptables(aksi, ip):
    subprocess.run(["iptables", aksi, "INPUT", "-s", ip, "-j", "DROP"], check=True)

def rekam(a):
    baru = not os.path.exists("lab_data.csv")
    s = sniffer(a.ip, a.iface)
    with open("lab_data.csv", "a", newline="") as f:
        w = csv.writer(f)
        if baru:
            w.writerow(FITUR + ["label"])
        akhir, n = time.time() + a.detik, 0
        while time.time() < akhir:
            time.sleep(LANGKAH)
            for v in ambil_fitur(time.time()).values():
                w.writerow(v + [a.label]); n += 1
    s.stop()
    print(f"{n} jendela berlabel {a.label} disimpan")

def latih(a):
    import joblib
    from sklearn.ensemble import RandomForestClassifier
    from sklearn.metrics import classification_report
    baris = list(csv.DictReader(open("lab_data.csv")))
    latihan, uji = [], []
    for label in sorted({r["label"] for r in baris}):   # bagi menurut waktu, bukan acak
        g = [r for r in baris if r["label"] == label]
        k = int(len(g) * 0.7); latihan += g[:k]; uji += g[k:]
    X = lambda d: np.array([[float(r[f]) for f in FITUR] for r in d])
    y = lambda d: [r["label"] for r in d]
    m = RandomForestClassifier(n_estimators=100, max_depth=8, class_weight="balanced", random_state=42)
    m.fit(X(latihan), y(latihan))
    print(classification_report(y(uji), m.predict(X(uji)), digits=4))
    joblib.dump(m, "lab_model.joblib")

def jaga(a):
    import joblib
    m = joblib.load("lab_model.joblib")
    kelas = list(m.classes_)
    diblokir, ditinjau = {}, {}
    s = sniffer(a.ip, a.iface)
    baru = not os.path.exists("lab_hasil.csv")
    f = open("lab_hasil.csv", "a", newline="")
    w = csv.writer(f)
    if baru:
        w.writerow(["waktu", "src", "label", "skor", "aksi", "mttd_dtk", "mttr_dtk"])
    print("Menjaga", a.ip, "- Ctrl+C untuk berhenti")
    try:
        while True:
            time.sleep(LANGKAH)
            now = time.time()
            for ip, akhir in list(diblokir.items()):
                if now >= akhir:
                    iptables("-D", ip); del diblokir[ip]
                    with kunci: buf[ip].clear(); terakhir.pop(ip, None)
                    print("Blokir dilepas", ip)
            for src, v in ambil_fitur(now).items():
                if src in diblokir or src in a.whitelist:
                    continue
                p = m.predict_proba([v])[0]
                skor = 1 - p[kelas.index("BENIGN")]
                if skor < 0.5:
                    continue
                deteksi = time.time()
                label = max((k for k in kelas if k != "BENIGN"), key=lambda k: p[kelas.index(k)])
                mttd = deteksi - mulai_episode[src]
                if skor >= 0.9:
                    iptables("-I", src)
                    mttr = time.time() - deteksi
                    diblokir[src] = time.time() + TTL
                    aksi = "block"
                elif now - ditinjau.get(src, 0) > TTL:
                    ditinjau[src], mttr, aksi = now, "", "escalate"
                else:
                    continue
                w.writerow([time.strftime("%F %T"), src, label, round(float(skor), 4), aksi,
                            round(mttd, 4), mttr if mttr == "" else round(mttr, 4)]); f.flush()
                print(f"{aksi:8} {src} {label} skor={skor:.2f} MTTD={mttd:.3f}s MTTR={mttr}")
    except KeyboardInterrupt:
        pass
    finally:
        for ip in diblokir:
            iptables("-D", ip)
        s.stop(); f.close()

if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("mode", choices=["rekam", "latih", "jaga"])
    p.add_argument("--ip"); p.add_argument("--iface")
    p.add_argument("--label", choices=["BENIGN", "DDoS", "PortScan"])
    p.add_argument("--detik", type=int, default=180)
    p.add_argument("--whitelist", nargs="*", default=[])
    a = p.parse_args()
    if a.mode != "latih" and not (a.ip and a.iface):
        p.error("--ip dan --iface wajib")
    if a.mode == "rekam" and not a.label:
        p.error("--label wajib")
    {"rekam": rekam, "latih": latih, "jaga": jaga}[a.mode](a)
