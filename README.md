# Credential Dataset Analyzer

Pipeline analisis dataset credential leak tiga tahap — mulai dari parsing mentah hingga klasifikasi mekanisme autentikasi. Seluruh proses bersifat **pasif dan baca-saja**; tidak ada login, autentikasi, atau pengiriman data yang dilakukan.

---

## Struktur Proyek

```
credential-analyzer/
│
├── input/                        # Dataset (TIDAK di-commit)
│   └── credential.txt
│
├── output/                       # Semua hasil analisis (TIDAK di-commit)
│   ├── normalized_credentials.csv
│   ├── grouped_domains.csv
│   ├── statistics.txt
│   ├── domain_intelligence.csv
│   ├── technology_summary.csv
│   ├── login_summary.csv
│   ├── security_summary.csv
│   ├── flow_classification.csv
│   ├── flow_summary.csv
│   └── unknown_flows.csv
│
├── tests/                        # Skrip uji cepat (tidak wajib dijalankan)
│   ├── test_intel.py             # Uji Phase 2 untuk 5 domain teratas
│   └── test_classifier.py        # Uji Phase 3 untuk 8 domain dengan login URL
│
│── Phase 1 – Parsing & Normalisasi
│   ├── parser.py                 # Parsing baris credential menjadi (url, username, password)
│   ├── normalizer.py             # Normalisasi URL dan ekstraksi domain via tldextract
│   ├── grouper.py                # Pengelompokan credential per registered domain
│   └── main.py                   # ▶ Entry point Phase 1
│
│── Phase 2 – Website Intelligence & Fingerprint
│   ├── fingerprinter.py          # HTTP request + deteksi server/CDN/CMS/login/keamanan
│   └── main_intelligence.py      # ▶ Entry point Phase 2
│
│── Phase 3 – Login Flow Classifier
│   ├── feature_extractor.py      # Fetch login page + ekstraksi 24 fitur autentikasi
│   ├── rule_engine.py            # Rule engine: fitur → label flow
│   ├── classifier.py             # Orkestrasi feature_extractor + rule_engine
│   └── main_classifier.py        # ▶ Entry point Phase 3
│
├── reporter.py                   # Pembuatan laporan CSV/TXT (digunakan semua phase)
├── requirements.txt
└── .gitignore
```

---

## Instalasi

```powershell
# 1. Buat virtual environment
python -m venv .venv

# 2. Aktifkan virtual environment
.\.venv\Scripts\Activate.ps1

# 3. Install dependensi
pip install -r requirements.txt
```

---

## Cara Menjalankan

> ⚠️ Semua perintah dijalankan dari **root direktori proyek** (`credential-analyzer/`).  
> Pastikan virtual environment sudah aktif.

### Phase 1 — Parsing & Normalisasi Domain

**Input :** `input/credential.txt`  
**Output:** `output/normalized_credentials.csv`, `output/grouped_domains.csv`, `output/statistics.txt`

```powershell
.\.venv\Scripts\python.exe main.py
```

---

### Phase 2 — Website Intelligence & Fingerprint

**Input :** `output/grouped_domains.csv` (hasil Phase 1)  
**Output:** `output/domain_intelligence.csv`, `output/technology_summary.csv`, `output/login_summary.csv`, `output/security_summary.csv`

```powershell
.\.venv\Scripts\python.exe main_intelligence.py
```

> 💡 Proses ini menganalisis ~17.000 domain secara paralel (50 thread). Dapat dihentikan kapan saja dengan `Ctrl+C` dan **dilanjutkan** otomatis saat dijalankan kembali.

---

### Phase 3 — Login Flow Classifier

**Input :** `output/domain_intelligence.csv` (hasil Phase 2)  
**Output:** `output/flow_classification.csv`, `output/flow_summary.csv`, `output/unknown_flows.csv`

```powershell
.\.venv\Scripts\python.exe main_classifier.py
```

> 💡 Hanya memproses domain yang memiliki URL login kandidat (~3.500 domain). Mendukung **resume otomatis** jika proses terhenti.

---

## Label Flow yang Dihasilkan (Phase 3)

| Label | Deskripsi |
|---|---|
| `Native Login` | Form username/email + password standar |
| `Native + Google OAuth` | Native login dengan tombol "Sign in with Google" |
| `Native + Microsoft SSO` | Native login dengan tombol Microsoft |
| `Native + Google + Microsoft` | Keduanya tersedia |
| `Native + reCAPTCHA` | Native login dilindungi Google reCAPTCHA |
| `Native + Cloudflare Turnstile` | Native login dilindungi Cloudflare Turnstile |
| `Native + hCaptcha` | Native login dilindungi hCaptcha |
| `Native + Google OAuth + CAPTCHA` | Native + Google + CAPTCHA |
| `Google OAuth Only` | Hanya login via Google (tanpa form password sendiri) |
| `Microsoft SSO Only` | Hanya login via Microsoft |
| `Keycloak` | Identity provider Keycloak |
| `Auth0` | Identity provider Auth0 |
| `Okta` | Identity provider Okta |
| `SAML` | Federasi SAML |
| `OpenID Connect` | Protokol OIDC |
| `Magic Link` | Login via tautan yang dikirim ke email |
| `Passwordless` | Autentikasi tanpa kata sandi |
| `Unknown` | Pola tidak dikenali (lihat `unknown_flows.csv`) |
| `No Login Page` | Halaman login tidak dapat diakses |

---

## Menjalankan Tes Cepat

```powershell
# Uji Phase 2 – fingerprint 5 domain teratas
.\.venv\Scripts\python.exe tests\test_intel.py

# Uji Phase 3 – klasifikasi 8 domain dengan login URL
.\.venv\Scripts\python.exe tests\test_classifier.py
```

---

## Catatan Etika

- Proyek ini **hanya melakukan HTTP GET pasif** untuk inventarisasi publik.
- Tidak ada login, pengisian form, pengiriman kredensial, atau bypass CAPTCHA.
- Dataset credential **tidak disimpan di repositori** (diatur via `.gitignore`).
