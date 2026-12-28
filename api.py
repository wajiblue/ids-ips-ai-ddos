"""Layer 2 + 3: terima event, pra-pemrosesan, inferensi, penjelasan SHAP.
Jalankan: uvicorn api:app --host 127.0.0.1 --port 8000
"""
import json, math, threading
from datetime import datetime, timezone
import joblib
import pandas as pd
import shap
from fastapi import FastAPI, HTTPException

paket = joblib.load("model_ids.joblib")
model, FITUR = paket["model"], paket["fitur"]
model.n_jobs = 1                      # lebih cepat untuk satu baris
kelas = list(model.classes_)
explainer = shap.TreeExplainer(model)

WHITELIST = {"192.168.10.1", "192.168.10.3", "192.168.10.50"}   # gateway, DNS, web server
AMBANG_ANALIS, AMBANG_BLOKIR = 0.50, 0.90
MITRE = {"DDoS": "T1498", "PortScan": "T1046"}
kunci = threading.Lock()
app = FastAPI()

@app.post("/ingest")
def ingest(event: dict):
    # Layer 2: validasi dan susun fitur sesuai urutan saat latih
    try:
        nilai = [float(event["features"][k]) for k in FITUR]
        meta = event["meta"]
    except (KeyError, TypeError, ValueError) as e:
        raise HTTPException(422, f"Event tidak lengkap: {e}")
    if not all(math.isfinite(v) for v in nilai):
        raise HTTPException(422, "Fitur berisi NaN atau tak hingga")
    X = pd.DataFrame([nilai], columns=FITUR)

    # Layer 3: inferensi
    prob = model.predict_proba(X)[0]
    skor = float(1 - prob[kelas.index("BENIGN")])
    label = kelas[int(prob.argmax())]
    if skor >= AMBANG_ANALIS and label == "BENIGN":
        label = max(MITRE, key=lambda k: prob[kelas.index(k)])
    aksi = "block" if skor >= AMBANG_BLOKIR else "escalate" if skor >= AMBANG_ANALIS else "log"

    # Arah aliran bisa terbalik, jadi jangan selalu memblokir Source IP
    src, dst = meta.get("Source IP"), meta.get("Destination IP")
    target = next((ip for ip in (src, dst) if ip and ip not in WHITELIST), None)
    if aksi == "block" and target is None:
        aksi = "escalate"

    penjelasan = []
    if aksi != "log":                 # SHAP hanya untuk alert
        sv = explainer.shap_values(X)
        i = kelas.index(label)
        v = sv[i][0] if isinstance(sv, list) else sv[0, :, i]
        for j in sorted(range(len(FITUR)), key=lambda j: -abs(v[j]))[:3]:
            penjelasan.append({"fitur": FITUR[j], "nilai": nilai[j], "shap": round(float(v[j]), 4)})

    hasil = {
        "event_id": event.get("event_id"),
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "src_ip": src, "dst_ip": dst,
        "label": label, "threat_score": round(skor, 4), "action": aksi,
        "target_ip": target if aksi != "log" else None,
        "mitre": MITRE.get(label) if aksi != "log" else None,
        "top_features": penjelasan,
    }
    with kunci, open("alerts.jsonl", "a") as f:
        f.write(json.dumps(hasil) + "\n")
    return hasil
