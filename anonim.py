"""Pseudonimisasi IP pada log sebelum dibagikan:  IDS_KEY=rahasia python anonim.py
Di Colab:  import os; os.environ["IDS_KEY"]="..."  lalu  !python anonim.py
Berkas asli tidak diubah; hasilnya di folder anon/. Simpan kunci di luar repositori.
"""
import glob, hashlib, hmac, os, re, sys

kunci = os.environ.get("IDS_KEY", "").encode()
if len(kunci) < 16:
    sys.exit("Setel IDS_KEY minimal 16 karakter.")
IP = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])")

def samar(m):
    return "ip-" + hmac.new(kunci, m.group().encode(), hashlib.sha256).hexdigest()[:12]

os.makedirs("anon", exist_ok=True)
for nama in ["alerts.jsonl", "tindakan.jsonl", "insiden.csv", "dasbor.html", "soar.log", "lab_hasil.csv"]:
    if os.path.exists(nama):
        with open(nama, encoding="utf-8") as f, open(f"anon/{nama}", "w", encoding="utf-8") as g:
            for baris in f:
                g.write(IP.sub(samar, baris))
        print("anon/" + nama)
