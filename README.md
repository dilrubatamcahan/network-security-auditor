# Ağ Güvenlik Denetçisi

> Otomatik Cisco IOS güvenlik denetim aracı — 15 kontrol, risk skorlama, PDF raporu.

![Python](https://img.shields.io/badge/Python-3.11+-blue)
![License](https://img.shields.io/badge/License-MIT-green)

## Genel Bakış

Cisco IOS cihazlarına SSH (Netmiko) üzerinden bağlanır, çalışan konfigürasyonu çeker ve 15 güvenlik kontrolü uygular. Renk kodlu terminal çıktısı ve risk puanlarını içeren profesyonel bir PDF raporu üretir.

Üç modda çalışır:
- **Mock modu** — dahili savunmasız konfigürasyon, gerçek cihaz gerekmez (demo için ideal)
- **Canlı mod** — Netmiko ile gerçek SSH bağlantısı
- **Dosya modu** — kaydedilmiş `show running-config` metin dosyasını denetle

## Güvenlik Kontrolleri

| # | Kontrol | Önem Derecesi | Maks. Puan |
|---|---------|---------------|------------|
| 1 | Telnet Devre Dışı | KRİTİK | 40 |
| 2 | SSH Sürüm 2 | YÜKSEK | 20 |
| 3 | Parola Şifreleme | KRİTİK | 40 |
| 4 | Enable Secret (vs Password) | KRİTİK | 40 |
| 5 | Giriş Banner'ı | ORTA | 10 |
| 6 | Console Zaman Aşımı | YÜKSEK | 20 |
| 7 | VTY Zaman Aşımı | YÜKSEK | 20 |
| 8 | VTY Erişim Listesi (ACL) | YÜKSEK | 20 |
| 9 | SNMP Güvenliği (varsayılan string yok) | KRİTİK | 40 |
| 10 | CDP Devre Dışı | ORTA | 10 |
| 11 | IP Kaynak Yönlendirme Kapalı | ORTA | 10 |
| 12 | Proxy ARP Kapalı | DÜŞÜK | 5 |
| 13 | NTP Yapılandırıldı | ORTA | 10 |
| 14 | Syslog Yapılandırıldı | ORTA | 10 |
| 15 | Kullanılmayan Arayüzler Kapalı | DÜŞÜK | 5 |

**Risk Seviyeleri:** 0 = Güvenli · 1–20 = Düşük · 21–50 = Orta · 51–100 = Yüksek · 100+ = Kritik

## Hızlı Başlangıç

```bash
pip install -r requirements.txt

# Demo (cihaz gerekmez)
python auditor.py --mock

# Gerçek cihaz
python auditor.py --host 192.168.1.1 --user admin --password Cisco123

# Kaydedilmiş konfigürasyon dosyası
python auditor.py --config kaydedilmis_konfig.txt
```

## Proje Yapısı

```
network-security-auditor/
├── auditor.py       # Ana giriş noktası — argüman ayrıştırma, orkestrasyon
├── checks.py        # 15 güvenlik kontrol fonksiyonu
├── report.py        # PDF rapor üretici (ReportLab)
├── mock_device.py   # Simüle edilmiş savunmasız Cisco konfigürasyonu
├── requirements.txt
└── reports/         # Üretilen PDF raporları (otomatik oluşturulur)
```

## Mimari

```
auditor.py
  ├── get_config_from_*()      → çalışan konfigürasyon string'i
  ├── checks.run_all_checks()  → sonuç dict listesi
  ├── print_results()          → terminal çıktısı
  └── report.generate_report() → PDF
```

`checks.py` içindeki her kontrol, konfigürasyon string'ini alıp şunu döndüren bağımsız bir fonksiyondur:
```python
{ name, status, severity, score, detail, recommendation }
```
Yeni kontrol eklemek = bir fonksiyon ekle + `ALL_CHECKS` listesine ekle.

## Örnek Çıktı

```
=================================================================
  AĞ GÜVENLİK DENETİM SONUÇLARI
=================================================================

-- KRİTİK --
  [BAŞARISIZ] Telnet Devre Dışı                (+40)
       Detay : VTY hatlarında Telnet bağlantısına izin veriliyor (şifresiz iletişim).
       Çözüm : Uygula: line vty 0 4 → transport input ssh
  [BAŞARISIZ] Parola Şifreleme                 (+40)
  [BAŞARISIZ] Enable Secret                    (+40)
  [BAŞARISIZ] SNMP Güvenliği                   (+40)

-- YÜKSEK --
  [GEÇTİ] SSH Sürüm 2                      (+0)
  [BAŞARISIZ] Console Zaman Aşımı              (+20)

  Toplam Risk Puanı : 175
  Risk Seviyesi     : KRİTİK RİSK
  Kontroller        : 15 toplam — 7 GEÇTİ / 6 BAŞARISIZ / 2 UYARI
```

## Kullanılan Teknolojiler

- **Netmiko** — ağ cihazları için çok satıcılı SSH kütüphanesi
- **ReportLab** — PDF üretimi
- **Python re** — regex tabanlı konfigürasyon ayrıştırma (harici ayrıştırıcı gerekmez)

## Lisans

MIT
