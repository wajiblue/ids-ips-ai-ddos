"""Layer 4 ringan: gabungkan alert menjadi insiden dan buat dasbor HTML.
Jalankan setelah replay: python korelasi.py
"""
import html, json
import pandas as pd

JEDA = 60  # detik; jeda lebih lama dari ini = insiden baru
TAKTIK = {"T1498": "Impact: Network Denial of Service", "T1046": "Discovery: Network Service Discovery"}

a = pd.read_json("alerts.jsonl", lines=True)
a = a[a["action"] != "log"].copy()
if a.empty:
    raise SystemExit("Tidak ada alert.")
a["timestamp"] = pd.to_datetime(a["timestamp"], utc=True, format="ISO8601")
a["target_ip"] = a["target_ip"].fillna("perlu ditinjau")
kunci = ["target_ip", "mitre"]
a = a.sort_values(kunci + ["timestamp"])
a["sesi"] = (a.groupby(kunci)["timestamp"].diff().dt.total_seconds() > JEDA).astype(int)
a["sesi"] = a.groupby(kunci)["sesi"].cumsum()

ins = a.groupby(kunci + ["sesi"]).agg(
    label=("label", "first"), mulai=("timestamp", "min"), selesai=("timestamp", "max"),
    jumlah_alert=("event_id", "size"), skor_maks=("threat_score", "max"),
    blokir=("action", lambda s: int((s == "block").sum()))).reset_index()
ins["taktik"] = ins["mitre"].map(TAKTIK)
ins["tingkat"] = ins.apply(
    lambda r: "Tinggi" if r.blokir and r.jumlah_alert >= 10 else "Sedang" if r.blokir else "Tinjau", axis=1)
ins = ins.drop(columns="sesi").sort_values("jumlah_alert", ascending=False)
ins.to_csv("insiden.csv", index=False)

ringkas = f"<p>Total alert: {len(a)} &middot; Insiden: {len(ins)}</p>"
halaman = ("<!doctype html><meta charset='utf-8'><title>Dasbor IDS</title>"
           "<style>body{font-family:sans-serif;margin:2em}table{border-collapse:collapse}"
           "td,th{border:1px solid #999;padding:6px}</style><h1>Dasbor Insiden IDS/IPS</h1>"
           + ringkas + ins.to_html(index=False, escape=True))
with open("dasbor.html", "w", encoding="utf-8") as f:
    f.write(halaman)
print(ins.to_string(index=False))
