"""MTTD dan MTTR SIMULASI dari replay (10 percobaan per serangan):  python ukur_mttd.py
Sefolder dengan api.py, soar.py, model_ids.joblib, replay/replay.csv.
"""
import json, os, signal, subprocess, sys, time, urllib.request
import pandas as pd

URL = "http://127.0.0.1:8000"
META = ["Flow ID", "Source IP", "Source Port", "Destination IP", "Destination Port", "Protocol", "Timestamp"]
d = pd.read_csv("replay/replay.csv", low_memory=False)
fitur = [c for c in d.columns if c not in META + ["Label"]]

def kirim(i, r):
    event = {"event_id": i, "meta": {k: r.get(k) for k in META}, "features": {k: r[k] for k in fitur}}
    req = urllib.request.Request(URL + "/ingest", json.dumps(event).encode(), {"Content-Type": "application/json"})
    urllib.request.urlopen(req, timeout=10).close()

def blokir_pertama():
    if os.path.exists("tindakan.jsonl"):
        for b in open("tindakan.jsonl"):
            if b.endswith("\n") and json.loads(b)["tindakan"] == "BLOKIR_SIMULASI":
                return json.loads(b)

for f in ("alerts.jsonl", "tindakan.jsonl"):
    if os.path.exists(f):
        os.replace(f, f + ".lama")
subprocess.run(["pkill", "-f", "uvicorn api:app"]); time.sleep(2)
api = subprocess.Popen([sys.executable, "-m", "uvicorn", "api:app", "--port", "8000"],
                       stdout=open("api.log", "w"), stderr=subprocess.STDOUT)
hasil = []
try:
    for _ in range(90):
        try:
            urllib.request.urlopen(URL + "/docs", timeout=2).close(); break
        except OSError:
            time.sleep(1)
    else:
        sys.exit("API gagal hidup, lihat api.log")
    for jenis in ("DDoS", "PortScan"):
        for n in range(10):
            if os.path.exists("tindakan.jsonl"):
                os.remove("tindakan.jsonl")
            soar = subprocess.Popen([sys.executable, "-u", "soar.py", "--ikuti"], stdout=subprocess.DEVNULL)
            time.sleep(2)
            for i, r in enumerate(d[d["Label"] == "BENIGN"].sample(20, random_state=n).to_dict("records")):
                kirim(i, r); time.sleep(0.02)
            t0, blok, ke = time.time(), None, 0
            for ke, r in enumerate(d[d["Label"] == jenis].sample(50, random_state=n).to_dict("records"), 1):
                kirim(1000 + ke, r); time.sleep(0.02)
                blok = blokir_pertama()
                if blok and blok.get("event_id", 0) > 1000:
                    break
            time.sleep(0.5)
            blok = blokir_pertama()
            soar.send_signal(signal.SIGINT); soar.wait(timeout=10)
            if not blok or blok["event_id"] <= 1000:
                hasil.append([jenis, n + 1, None, None, None]); continue
            waktu_blok = pd.Timestamp(blok["waktu"]).timestamp()
            mttr = blok["waktu_respons_dtk"]
            hasil.append([jenis, n + 1, blok["event_id"] - 1000, waktu_blok - mttr - t0, mttr])
finally:
    api.terminate()

h = pd.DataFrame(hasil, columns=["serangan", "percobaan", "aliran_ke", "mttd_dtk", "mttr_dtk"])
h.to_csv("mttd_mttr.csv", index=False)
print(h.to_string(index=False))
print(h.groupby("serangan")[["aliran_ke", "mttd_dtk", "mttr_dtk"]].agg(["mean", "median", "max"]).T)
