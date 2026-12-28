"""Siapkan CIC-IDS2017 (GeneratedLabelledFlows) untuk latih model dan replay.
Taruh 2 CSV Jumat sore (DDos dan PortScan) di folder 'mentah', lalu: python siapkan_data.py
Hasil: data/train.csv (80%) dan replay/replay.csv (20%, tidak ikut dilatih)
"""
import glob, os
import numpy as np
import pandas as pd

ID = ["Flow ID", "Source IP", "Source Port", "Destination IP", "Destination Port", "Protocol", "Timestamp"]

files = sorted(glob.glob("mentah/*.csv"))
if not files:
    raise SystemExit("Tidak ada file CSV di folder 'mentah'.")
bagian = []
for f in files:
    d = pd.read_csv(f, encoding="latin-1", low_memory=False)
    d.columns = d.columns.str.strip()
    bagian.append(d)
    print(f, len(d), "baris")
df = pd.concat(bagian, ignore_index=True)

df = df[df["Label"].isin(["BENIGN", "DDoS", "PortScan"])]
fitur = [c for c in df.columns if c not in ID + ["Label"]]
df[fitur] = df[fitur].apply(pd.to_numeric, errors="coerce").astype("float32")
df = df.replace([np.inf, -np.inf], np.nan).dropna(subset=fitur + ["Label"])
# Buang baris kembar agar data replay tidak sama persis dengan data latih
df = df.drop_duplicates(subset=fitur)

replay = df.groupby("Label").sample(frac=0.2, random_state=42).sort_index()
train = df.drop(replay.index)

os.makedirs("data", exist_ok=True)
os.makedirs("replay", exist_ok=True)
train[fitur + ["Label"]].to_csv("data/train.csv", index=False)
replay.to_csv("replay/replay.csv", index=False)
print("\nTrain:\n", train["Label"].value_counts(), "\n\nReplay:\n", replay["Label"].value_counts())
