"""Jalankan API, SOAR, dan replay sekaligus:  python demo_layer5.py
Taruh sefolder dengan api.py, soar.py, replay.py, model_ids.joblib, dan replay/replay.csv.
"""
import os, signal, subprocess, sys, time, urllib.request

perlu = ["api.py", "soar.py", "replay.py", "model_ids.joblib", "replay/replay.csv"]
kurang = [f for f in perlu if not os.path.exists(f)]
if kurang:
    sys.exit(f"File belum ada di {os.getcwd()}: {', '.join(kurang)}")

def hidup():
    try:
        urllib.request.urlopen("http://127.0.0.1:8000/docs", timeout=2).close()
        return True
    except OSError:
        return False

for f in ("alerts.jsonl", "tindakan.jsonl"):
    if os.path.exists(f):
        os.replace(f, f + ".lama")          # simpan hasil sebelumnya
subprocess.run(["pkill", "-f", "uvicorn api:app"])
time.sleep(2)

api = subprocess.Popen([sys.executable, "-m", "uvicorn", "api:app", "--port", "8000"],
                       stdout=open("api.log", "w"), stderr=subprocess.STDOUT)
soar = None
try:
    for _ in range(90):
        if hidup():
            break
        if api.poll() is not None:
            break
        time.sleep(1)
    if not hidup():
        sys.exit("API gagal hidup. Isi api.log:\n" + open("api.log").read()[-2000:])
    print("API aktif")
    soar = subprocess.Popen([sys.executable, "-u", "soar.py", "--ikuti"],
                            stdout=open("soar.log", "w"), stderr=subprocess.STDOUT)
    time.sleep(3)
    subprocess.run([sys.executable, "replay.py", "--acak", "--limit", "5000", "--rate", "100",
                    "--url", "http://127.0.0.1:8000/ingest"])
    time.sleep(3)
finally:
    if soar:
        soar.send_signal(signal.SIGINT)
        soar.wait(timeout=10)
    api.terminate()

log = open("soar.log").read().splitlines()
print(f"\n=== soar.log ({len(log)} baris) ===")
print("\n".join(log[:20]))
