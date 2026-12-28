# Deteksi dan Pencegahan Intrusi Berbasis AI (End-to-End)

Studi kasus DDoS (utama) dan Port Scanning, dengan dataset CIC-IDS2017.
**Serangan dan pemblokiran hanya disimulasikan.** Tidak ada perintah `iptables` yang dijalankan.

| Lapisan | Berkas |
|---|---|
| L1 Data Collection (replay) | `replay.py` |
| L2 Preprocessing + L3 Inferensi (Random Forest, SHAP) | `api.py` |
| L4 Korelasi dan MITRE ATT&CK (modul ringan, bukan SIEM penuh) | `korelasi.py` |
| L5 Respons bertingkat | `soar.py` |

## Persiapan
1. `pip install -r requirements.txt`
2. Unduh `GeneratedLabelledFlows.zip` CIC-IDS2017 dari situs Canadian Institute for Cybersecurity (UNB).
3. Salin dua CSV `Friday-WorkingHours-Afternoon-DDos` dan `-PortScan` ke folder `mentah/`.

## Menjalankan
    python siapkan_data.py    # data/train.csv dan replay/replay.csv
    python latih_model.py     # model_ids.joblib
    python demo_layer5.py     # API + SOAR + replay (Linux/Colab, butuh pkill)
    python korelasi.py        # insiden.csv dan dasbor.html
    python analisis.py        # model v2, uji evasion, FP/FN, SHAP

`demo_layer5.py` memutar 5.000 event. Untuk evaluasi penuh, jalankan API lalu `replay.py --url`.

## Docker (hanya API, setelah model dilatih)
    docker build -t ids-api .
    docker run --rm -p 127.0.0.1:8000:8000 -v "$PWD/model_ids.joblib:/app/model_ids.joblib" ids-api

Versi `scikit-learn` saat memuat model harus sama dengan saat melatihnya.

## Respons
| Threat score | Tindakan |
|---|---|
| < 0,50 | Dicatat |
| 0,50 s.d. < 0,90 | Menunggu analis (`python soar.py --setujui <IP>`) |
| >= 0,90 | Blokir simulasi 300 detik |

## Keterbatasan
- Replay dataset, bukan serangan langsung; MTTD/MTTR nyata belum diukur.
- Data latih dan uji berasal dari sesi rekaman yang sama.
- Model awal mudah dielakkan dengan padding; lihat `hasil/evasion.csv`.
- IP pada log belum dianonimkan. Jangan unggah log bila memakai data nyata.

## Video demo
Tautan: (isi)
