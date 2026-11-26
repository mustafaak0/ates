# 🔬 ATES Laboratuvarı

30 saniyede hazır, kasıtlı olarak savunmasız bir hedef makine (OWASP Juice Shop).

## Kurulum

```bash
cd lab
docker compose up -d
```

Açılınca: **http://localhost:3000** (sadece kendi bilgisayarından erişilebilir).

## ATES ile tara

```bash
# proje kökünden (repo ana klasöründen):
py -3 -m ates portscan 127.0.0.1 --ports 22,80,443,3000,8080
py -3 -m ates webenum http://127.0.0.1:3000
py -3 -m ates report
```

## Kapat

```bash
docker compose down
```

## ⚠️ Önemli

Juice Shop **bilerek savunmasızdır**. Port `127.0.0.1`'e bağlı olduğundan dışarıdan
erişilemez — bu şekilde bırak, internete açma.
