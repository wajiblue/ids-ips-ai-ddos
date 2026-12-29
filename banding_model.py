"""Bandingkan beberapa model:  python banding_model.py
Sefolder dengan model_ids.joblib, data/train.csv, replay/replay.csv.
"""
import time
import joblib, numpy as np, pandas as pd
from sklearn.ensemble import HistGradientBoostingClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.model_selection import train_test_split
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler
from sklearn.tree import DecisionTreeClassifier
from sklearn.utils.class_weight import compute_sample_weight

v1 = joblib.load("model_ids.joblib"); F = v1["fitur"]
KELAS = ["BENIGN", "DDoS", "PortScan"]          # urutan alfabet, sama dengan Random Forest
def muat(f):
    d = pd.read_csv(f, low_memory=False); d[F] = d[F].astype("float64"); return d
tr, d = muat("data/train.csv"), muat("replay/replay.csv")
# sama dengan latih_model.py: hanya 60% data yang dipakai melatih
tr, _ = train_test_split(tr, test_size=0.4, stratify=tr["Label"], random_state=42)
X, y = tr[F], tr["Label"].map(KELAS.index).to_numpy()

def ubah(x, pad=0, lambat=1):                    # sama dengan uji evasion sebelumnya
    x = x.copy(); n = x["Total Fwd Packets"]
    for c in ["Fwd Packet Length Mean", "Fwd Packet Length Max", "Fwd Packet Length Min", "Avg Fwd Segment Size"]:
        x[c] += pad
    for c in ["Total Length of Fwd Packets", "Subflow Fwd Bytes"]:
        x[c] += pad * n
    bagi = pad * n / (n + x["Total Backward Packets"]).clip(lower=1)
    x["Packet Length Mean"] += bagi; x["Average Packet Size"] += bagi
    x["Flow Bytes/s"] += pad * n / (x["Flow Duration"].clip(lower=1) / 1e6)
    for c in F:
        if "IAT" in c or c == "Flow Duration": x[c] *= lambat
        if c.endswith("/s"): x[c] /= lambat
    return x

model = {
    "Logistic Regression": make_pipeline(StandardScaler(), LogisticRegression(max_iter=1000, class_weight="balanced")),
    "Decision Tree": DecisionTreeClassifier(max_depth=15, class_weight="balanced", random_state=42),
    "Hist Gradient Boosting": HistGradientBoostingClassifier(random_state=42),
}
try:
    from xgboost import XGBClassifier
    model["XGBoost"] = XGBClassifier(n_estimators=100, max_depth=8, random_state=42, n_jobs=-1)
except ImportError:
    print("xgboost tidak terpasang, dilewati")

serang = (d["Label"] != "BENIGN").to_numpy()
atk = d[serang]
skenario = {"asli": atk, "pad50": ubah(atk, pad=50), "lambat100": ubah(atk, lambat=100)}
hasil = []
for nama in ["Random Forest"] + list(model):
    if nama == "Random Forest":
        m, latih = v1["model"], np.nan
    else:
        m = model[nama]; t = time.perf_counter()
        if nama in ("XGBoost", "Hist Gradient Boosting"):
            m.fit(X, y, sample_weight=compute_sample_weight("balanced", y))
        else:
            m.fit(X, y)
        latih = time.perf_counter() - t
    if hasattr(m, "n_jobs"):
        m.n_jobs = 1
    skor = lambda x: 1 - m.predict_proba(x[F])[:, 0]
    satu = []
    for i in range(200):
        t = time.perf_counter(); m.predict_proba(d[F].iloc[[i]]); satu.append(time.perf_counter() - t)
    s = skor(d)
    r = {"model": nama, "latih_dtk": latih, "latensi_1baris_ms": np.median(satu) * 1000}
    for th in (0.5, 0.9):
        al = s >= th; tp = (al & serang).sum(); fp = (al & ~serang).sum(); fn = (~al & serang).sum()
        k = f"@{th}"
        r.update({"precision" + k: tp / max(tp + fp, 1), "recall" + k: tp / (tp + fn),
                  "f1" + k: 2 * tp / (2 * tp + fp + fn), "FP" + k: int(fp), "FN" + k: int(fn)})
    for sk, x in skenario.items():
        sx = skor(x)
        for kls in ("DDoS", "PortScan"):
            v = sx[(x["Label"] == kls).to_numpy()]
            r[f"{sk}_{kls}@0.5"] = (v >= .5).mean(); r[f"{sk}_{kls}@0.9"] = (v >= .9).mean()
    hasil.append(r); print("selesai:", nama)

h = pd.DataFrame(hasil).set_index("model")
h.to_csv("model_banding.csv")
print(h.T.to_string(float_format=lambda v: f"{v:.5f}"))
