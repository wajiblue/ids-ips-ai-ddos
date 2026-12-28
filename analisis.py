"""Jalankan di folder proyek: python analisis.py
Menghasilkan folder hasil/: metrik v1 vs v2, uji evasion, analisis FP/FN, gambar SHAP, dasbor, log.
"""
import os
import joblib, numpy as np, pandas as pd, shap
import matplotlib; matplotlib.use("Agg")
import matplotlib.pyplot as plt
from sklearn.ensemble import RandomForestClassifier

os.makedirs("hasil", exist_ok=True)
v1 = joblib.load("model_ids.joblib"); F = v1["fitur"]
def muat(f):
    d = pd.read_csv(f, low_memory=False); d[F] = d[F].astype("float64"); return d
tr, d = muat("data/train.csv"), muat("replay/replay.csv")

def ubah(x, pad=0, lambat=1, arah="Fwd"):
    """Padding (byte per paket, arah Fwd/Bwd) dan perlambatan pada level fitur (perkiraan)."""
    x = x.copy()
    n = x["Total Fwd Packets" if arah == "Fwd" else "Total Backward Packets"]
    ada = (n > 0).astype(float)
    for c in ["Packet Length Mean", "Packet Length Max", "Packet Length Min"]:
        x[f"{arah} {c}"] += pad * ada
    x[f"Avg {arah} Segment Size"] += pad * ada
    for c in [f"Total Length of {arah} Packets", f"Subflow {arah} Bytes"]:
        x[c] += pad * n
    bagi = pad * n / (x["Total Fwd Packets"] + x["Total Backward Packets"]).clip(lower=1)
    x["Packet Length Mean"] += bagi; x["Average Packet Size"] += bagi
    x["Flow Bytes/s"] += pad * n / (x["Flow Duration"].clip(lower=1) / 1e6)
    for c in F:
        if "IAT" in c or c == "Flow Duration": x[c] *= lambat
        if c.endswith("/s"): x[c] /= lambat
    return x

# ---------- 1. Model v2 ----------
rng = np.random.default_rng(42)
a = tr[tr["Label"] != "BENIGN"]
m2 = RandomForestClassifier(n_estimators=100, max_depth=15, class_weight="balanced", n_jobs=-1, random_state=42)
gab = pd.concat([tr, ubah(a, rng.integers(0, 601, len(a)), 10 ** rng.uniform(0, 2, len(a)))])
m2.fit(gab[F], gab["Label"])
joblib.dump({"model": m2, "fitur": F, "ambang": 0.9}, "model_ids_v2.joblib")
model = {"v1": v1["model"], "v2": m2}

def skor(m, x):
    return 1 - m.predict_proba(x[F])[:, list(m.classes_).index("BENIGN")]

serang = (d["Label"] != "BENIGN").to_numpy()
baris = []
for nama, m in model.items():
    s = skor(m, d)
    for t in (0.5, 0.9):
        al = s >= t; tp = (al & serang).sum(); fp = (al & ~serang).sum(); fn = (~al & serang).sum()
        baris.append([nama, t, tp / max(tp + fp, 1), tp / (tp + fn), 2 * tp / (2 * tp + fp + fn),
                      fp / (~serang).sum(), fp, fn])
met = pd.DataFrame(baris, columns="model ambang precision recall f1 fpr FP FN".split())

atk = d[serang]
skenario = [("asli", {}), ("pad 50", dict(pad=50)), ("pad 200", dict(pad=200)), ("pad 500", dict(pad=500)),
            ("lambat 10x", dict(lambat=10)), ("lambat 100x", dict(lambat=100)),
            # di luar jenis/rentang yang dipakai melatih v2
            ("BARU pad 1500", dict(pad=1500)), ("BARU lambat 500x", dict(lambat=500)),
            ("BARU pad bwd 200", dict(pad=200, arah="Bwd"))]
ev = []
for nama, kw in skenario:
    x = ubah(atk, **kw)
    for v, m in model.items():
        s = skor(m, x)
        for k in ("DDoS", "PortScan"):
            sk = s[(x["Label"] == k).to_numpy()]
            ev.append([nama, v, k, (sk >= .5).mean(), (sk >= .9).mean()])
ev = pd.DataFrame(ev, columns="skenario model kelas recall_050 recall_090".split())
met.to_csv("hasil/metrik.csv", index=False); ev.to_csv("hasil/evasion.csv", index=False)
print(met.to_string(index=False)); print(ev.to_string(index=False))

# ---------- 5. Salah deteksi model v1 ----------
s = skor(v1["model"], d)
kelompok = {"FP": (~serang) & (s >= .5), "FN": serang & (s < .5)}
penting = pd.Series(v1["model"].feature_importances_, index=F).nlargest(8).index
kolom = [c for c in ["Source IP", "Destination IP", "Destination Port", "Label"] if c in d]
for nama, m in kelompok.items():
    t = d.loc[m, kolom + list(penting)].assign(skor=s[m]); t.to_csv(f"hasil/{nama}.csv", index=False)
    print(f"\n== {nama}: {len(t)} aliran ==")
    if len(t): print(t[kolom + ["skor"]].to_string(index=False))
med = pd.DataFrame({k: d.loc[m, penting].median() for k, m in {
    "BENIGN_benar": (~serang) & (s < .5), "Serangan_benar": serang & (s >= .5), **kelompok}.items()})
med.to_csv("hasil/median_fitur.csv"); print("\nMedian fitur:\n", med.to_string())

# ---------- 2. Gambar SHAP, dasbor, log ----------
ex = shap.TreeExplainer(v1["model"])
def nilai_shap(x, k):
    sv = ex.shap_values(x[F]); i = list(v1["model"].classes_).index(k)
    return sv[i] if isinstance(sv, list) else sv[:, :, i]
for k in ("DDoS", "PortScan"):
    c = d[d["Label"] == k]; c = c.sample(min(200, len(c)), random_state=1)
    r = pd.Series(np.abs(nilai_shap(c, k)).mean(0), index=F).nlargest(10)[::-1]
    plt.figure(figsize=(6, 4)); plt.barh(r.index, r.values, color="0.3")
    plt.xlabel("rata-rata |SHAP|"); plt.title(f"Fitur terpenting: {k}"); plt.tight_layout()
    plt.savefig(f"hasil/shap_{k}.png", dpi=200); plt.close()

def gambar_teks(teks, nama):
    fig = plt.figure(figsize=(12, .25 * len(teks) + .4)); plt.axis("off")
    plt.text(0, 1, "\n".join(teks), family="monospace", fontsize=8, va="top")
    fig.savefig(nama, dpi=200, bbox_inches="tight"); plt.close(fig)
if os.path.exists("insiden.csv"):
    i = pd.read_csv("insiden.csv")[["target_ip", "mitre", "label", "jumlah_alert", "skor_maks", "blokir", "tingkat"]]
    gambar_teks(["Dasbor Insiden IDS/IPS", ""] + i.to_string(index=False).split("\n"), "hasil/dasbor.png")
if os.path.exists("tindakan.jsonl"):
    log = open("tindakan.jsonl").read().splitlines()[:20]
    gambar_teks([b[:150] for b in log], "hasil/log_respons.png")
print("\nSelesai. Lihat folder hasil/")
