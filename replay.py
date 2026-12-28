"""Layer 1: alirkan replay/replay.csv sebagai event JSON.
  python replay.py --limit 20 --acak              (tampil di layar)
  python replay.py --rate 50 --url http://127.0.0.1:8000/ingest
Label asli disimpan terpisah di ground_truth.csv untuk evaluasi.
"""
import argparse, csv, json, time, urllib.request
import pandas as pd

a = argparse.ArgumentParser()
a.add_argument("--file", default="replay/replay.csv")
a.add_argument("--rate", type=float, default=50, help="event per detik")
a.add_argument("--limit", type=int, default=0, help="0 = semua")
a.add_argument("--acak", action="store_true", help="acak urutan baris")
a.add_argument("--url", help="alamat Layer 2; jika kosong, cetak ke layar")
args = a.parse_args()
if args.rate <= 0:
    raise SystemExit("--rate harus lebih dari 0")

df = pd.read_csv(args.file, low_memory=False)
if args.acak:
    df = df.sample(frac=1, random_state=42)
if args.limit:
    df = df.head(args.limit)

META = ["Flow ID", "Source IP", "Source Port", "Destination IP", "Destination Port", "Protocol", "Timestamp"]
fitur = [c for c in df.columns if c not in META + ["Label"]]
terkirim = gagal = 0
with open("ground_truth.csv", "w", newline="") as f:
    gt = csv.writer(f)
    gt.writerow(["event_id", "label", "waktu_kirim"])
    mulai = time.time()
    try:
        for i, baris in enumerate(df.to_dict("records")):
            time.sleep(max(0, mulai + i / args.rate - time.time()))
            event = {
                "event_id": i,
                "sent_at": time.time(),
                "meta": {k: baris.get(k) for k in META},
                "features": {k: baris[k] for k in fitur},
            }
            data = json.dumps(event)
            gt.writerow([i, baris["Label"], event["sent_at"]])
            if args.url:
                req = urllib.request.Request(args.url, data.encode(), {"Content-Type": "application/json"})
                try:
                    urllib.request.urlopen(req, timeout=5).close()
                    terkirim += 1
                except OSError as e:
                    gagal += 1
                    print(f"Gagal event {i}: {e}")
            else:
                print(data)
                terkirim += 1
    except KeyboardInterrupt:
        print("Dihentikan.")
print(f"Selesai. Terkirim: {terkirim}, gagal: {gagal}")
