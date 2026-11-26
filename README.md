# 🔥 ATES — Adversarial Testing & Emulation Suite

<!-- CI badge: `gh auth refresh -s workflow` sonrasi ci.yml push'laninca aktiflestir
[![CI](https://github.com/mustafaak0/ates/actions/workflows/ci.yml/badge.svg)](https://github.com/mustafaak0/ates/actions/workflows/ci.yml)
-->
[![Python 3.9+](https://img.shields.io/badge/python-3.9%2B-blue.svg)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](./LICENSE)

> **ATES** (*ateş*): eğitim amaçlı, **sıfır bağımlılıklı** (yalnızca Python standart kütüphanesi)
> kırmızı takım araç seti. Kendi Docker laboratuvarında ve **yazılı izin verdiğin** sistemlerde
> kullanılmak üzere tasarlandı — ayrıca mavi takım eğitimi için saldırı trafikli log üretir ve tespit eder.

---

## ⚠️ Etik Kullanım ve Sorumluluk

Bu araç seti **yalnızca eğitim, CTF ve izinli sızma testi** senaryoları içindir.

- ✅ Kendi laboratuvarın (Docker, VM, juice-shop)
- ✅ CTF platformları, tasarlanmış savunmasız makineler
- ✅ Yazılı sözleşme/imkan ile yetkili olduğun pentest kapsamları
- ❌ İzinsiz herhangi bir sistem — **yasa dışıdır** (Türkiye'de TCK m. 243–245 kapsamına girebilir)

Sorumluluk tamamen kullanıcıya aittir. `simulate` modülü hariç hiçbir modül saldırı trafiğini
gizlemeye çalışmaz; tüm istekler `ATES` User-Agent'ı ile gönderilir.

---

## 🧰 Modüller

| Modül | Ne yapar | Örnek |
|---|---|---|
| `recon` | Pasif keşif: DNS, reverse DNS, HTTP(S) başlıkları, `robots.txt` | `py -3 -m ates recon example.com` |
| `portscan` | TCP connect taraması (top portlar / aralık / özel liste) | `py -3 -m ates portscan 127.0.0.1 --ports top` |
| `webenum` | Web dizin/endpoint keşfi (yerleşik 49 kelimelik liste veya kendi listesi) | `py -3 -m ates webenum http://127.0.0.1:3000` |
| `simulate` | İçine saldırı eklenmiş **sentetik access log** üretir (mavi takım eğitimi) | `py -3 -m ates simulate --lines 1000` |
| `detect` | Loglarda SQLi/traversal/XSS imzası + brute force/dizin tarama **davranış** analizi | `py -3 -m ates detect outputs/*.log` |
| `report` | `outputs/*.json` bulgularından Markdown + HTML rapor | `py -3 -m ates report` |

## 🚀 Kurulum

```bash
git clone https://github.com/mustafaak0/ates.git
cd ates
py -3 -m ates --help     # Windows
python3 -m ates --help   # Linux / macOS
```

Bağımlılık yok — `pip install` gerekmez.

## 🧪 Laboratuvar (hedef makine)

```bash
docker compose -f lab/docker-compose.yml up -d
# → OWASP Juice Shop: http://localhost:3000 (sadece 127.0.0.1'den)
```

Sonra tara:

```bash
py -3 -m ates portscan 127.0.0.1 --ports 22,80,443,3000,8080
py -3 -m ates webenum http://127.0.0.1:3000
py -3 -m ates report
```

Ayrıntılar: [`lab/README.md`](./lab/README.md)

## 🔁 Kırmızı ↔ Mavi Takım Döngüsü

ATES'in en eğlenceli yanı: kırmızı takım saldırısı üret, mavi takım tespit et.

```bash
# 1. Kırmızı takım: saldırı trafikli log üret
py -3 -m ates simulate --lines 1000 --seed 42

# 2. Mavi takım: tespit et
py -3 -m ates detect outputs/2026*-simulated.log

# 3. Doğrulama: ground truth ile karşılaştır
#    (simulate çıktısındaki planted + attacker IP'e bak)
```

`simulate` bu saldırıları eker: **SQLi** (sqlmap UA), **path traversal**, **XSS**,
**brute force** (12×401), **dizin taraması** (15×404). Hepsi tek attacker IP'ten gelir.
Sitemi kendin de yazabilirsin — `ates detect` gerçek Apache/Nginx loglarında da çalışır.
Wireshark ile çalışıyorsan üretilen logu Lab exercises'inde filtre pratiği için de kullanabilirsin.

## 📁 Proje Yapısı

```
ates/
├── ates/
│   ├── cli.py              # argparse CLI
│   ├── utils.py            # çıktı/HTTP yardımcıları
│   └── modules/
│       ├── recon.py        # DNS, başlık, robots.txt
│       ├── portscan.py     # TCP connect scan
│       ├── webenum.py      # dizin keşfi
│       ├── simulate.py     # sentetik saldırı logu
│       ├── detect.py       # imza + davranış tespiti
│       └── reporter.py     # MD + HTML rapor
├── lab/
│   ├── docker-compose.yml  # Juice Shop hedefi (localhost-only)
│   └── README.md
├── .github/workflows/ci.yml
└── outputs/                # (gitignore) JSON bulguları + raporlar
```

## 🗺️ Yol Haritası

- [ ] Subdomain keşfi (sertifikalar + passively)
- [ ] Banner grablama (SMTP/FTP/SSH)
- [ ] PCAP desteği (Scapy) → Wireshark entegrasyonu
- [ ] Rapor şablonları (CVSS v4 eşleme tablosu)
- [ ] Kelime listesi paketleri (TR dosya adları)

## 🤝 Katkı

Issue ve PR'lar memnuniyetle! Yeni modül eklerken kural basit:
**saldırı gizlemeyen, izinli lab'da çalışan, stdlib-only** araçlar.

## 📜 Lisans

[MIT](./LICENSE) — © 2026 mustafaak0

---

# 🇬🇧 English

**ATES** (from Turkish *ateş*, "fire") is an educational, zero-dependency
(Python stdlib only) red-team toolkit for lab environments and authorized
engagements. It also generates synthetic attack-laden access logs and detects
them — a compact red/blue training loop.

**Ethics:** authorized targets only (your lab, CTFs, written-scope pentests).
All requests identify themselves with an `ATES` User-Agent. See the Turkish
section above for the full statement.

```bash
python3 -m ates recon example.com
python3 -m ates portscan 127.0.0.1 --ports top
python3 -m ates webenum http://127.0.0.1:3000
python3 -m ates simulate --lines 1000 --seed 42
python3 -m ates detect outputs/<stamp>-simulated.log
python3 -m ates report
```

License: [MIT](./LICENSE).
