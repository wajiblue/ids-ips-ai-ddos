"""Latih model deteksi DDoS dan Port Scan dari CIC-IDS2017.
Pasang : pip install pandas numpy scikit-learn joblib shap
Letakkan 2 file CSV di folder 'data', lalu: python latih_model.py
"""
import glob, json, time
import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import classification_report, confusion_matrix, precision_recall_fscore_support
from sklearn.model_selection import train_test_split

KELAS = ["BENIGN", "DDoS", "PortScan"]

# 1. Muat dan bersihkan
files = glob.glob("data/*.csv")
if not files:
    raise SystemExit("Tidak ada file CSV di folder 'data'.")
bagian = []
for f in files:
    d = pd.read_csv(f, low_memory=False)
    d.columns = d.columns.str.strip()          # nama kolom asli berspasi di depan
    angka = d.columns.drop("Label")
    d[angka] = d[angka].apply(pd.to_numeric, errors="coerce").astype("float32")
    bagian.append(d)
df = pd.concat(bagian, ignore_index=True)
df = df[df["Label"].isin(KELAS)].replace([np.inf, -np.inf], np.nan).dropna()
# Port tujuan dibuang agar model tidak sekadar menghafal port
df = df.drop(columns=["Destination Port"], errors="ignore").drop_duplicates()
print(df["Label"].value_counts())

# 2. Bagi data: latih 60%, validasi 20%, uji 20%
X, y = df.drop(columns="Label"), df["Label"]
X_tr, X_tmp, y_tr, y_tmp = train_test_split(X, y, test_size=0.4, stratify=y, random_state=42)
X_val, X_te, y_val, y_te = train_test_split(X_tmp, y_tmp, test_size=0.5, stratify=y_tmp, random_state=42)

# 3. Latih
model = RandomForestClassifier(n_estimators=100, max_depth=15, class_weight="balanced",
                               n_jobs=-1, random_state=42)
model.fit(X_tr, y_tr)

# 4. Pilih ambang dari data validasi (threat score = 1 - peluang BENIGN)
i_benign = list(model.classes_).index("BENIGN")
skor_val = 1 - model.predict_proba(X_val)[:, i_benign]
ambang_blokir = float(np.clip(np.quantile(skor_val[y_val == "BENIGN"], 0.999), 0.5, 0.99))

# 5. Evaluasi pada data uji
pred = model.predict(X_te)
print(classification_report(y_te, pred, digits=4))
print("Confusion matrix", list(model.classes_))
print(confusion_matrix(y_te, pred, labels=model.classes_))

mulai = time.perf_counter()
skor = 1 - model.predict_proba(X_te)[:, i_benign]
latensi = (time.perf_counter() - mulai) / len(X_te) * 1000

serang, alarm = (y_te != "BENIGN").to_numpy(), skor >= ambang_blokir
p, r, f1, _ = precision_recall_fscore_support(serang, alarm, average="binary", zero_division=0)
hasil = {"ambang_blokir": ambang_blokir, "precision": p, "recall": r, "f1": f1,
         "fpr": float(alarm[~serang].mean()), "latensi_batch_ms_per_flow": latensi}
print(json.dumps(hasil, indent=2))

# 6. Fitur paling berpengaruh (global)
penting = pd.Series(model.feature_importances_, index=X.columns).nlargest(10)
print(penting)

joblib.dump({"model": model, "fitur": list(X.columns), "ambang": ambang_blokir}, "model_ids.joblib")
with open("hasil_evaluasi.json", "w") as f:
    json.dump(hasil, f, indent=2)
penting.to_csv("fitur_penting.csv")
