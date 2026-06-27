"""
Ağ Güvenlik Denetçisi — ana giriş noktası.

Modlar:
  --mock          Dahili mock Cisco konfigürasyonu kullan (gerçek cihaz gerekmez)
  --host <ip>     Netmiko ile gerçek bir Cisco cihazına bağlan
  --config <file> Kaydedilmiş bir running-config dosyasını denetle

Örnekler:
  python auditor.py --mock
  python auditor.py --host 192.168.1.1 --user admin --password Cisco123 --device cisco_ios
  python auditor.py --config kaydedilmis_konfig.txt
"""

import argparse
import os
import sys
from datetime import datetime

from checks import run_all_checks
from report import generate_report


# ---------------------------------------------------------------------------
# Konfigürasyon alma
# ---------------------------------------------------------------------------

def get_config_from_mock() -> tuple[str, dict]:
    from mock_device import get_mock_config
    config = get_mock_config()
    device_info = {
        "hostname":    "CORE-SW-01 (MOCK)",
        "ip":          "192.168.1.1 (simüle)",
        "device_type": "cisco_ios",
        "auditor":     "OtoDenetçi v1.0",
    }
    return config, device_info


def get_config_from_device(host: str, user: str, password: str,
                            device_type: str, secret: str = "") -> tuple[str, dict]:
    try:
        from netmiko import ConnectHandler
    except ImportError:
        sys.exit("netmiko kurulu değil. Çalıştır: pip install netmiko")

    print(f"[*] {host} ({device_type}) adresine bağlanılıyor ...")
    conn_params = {
        "device_type": device_type,
        "host":        host,
        "username":    user,
        "password":    password,
    }
    if secret:
        conn_params["secret"] = secret

    with ConnectHandler(**conn_params) as conn:
        if secret:
            conn.enable()
        print("[*] Bağlandı. Çalışan konfigürasyon alınıyor ...")
        config = conn.send_command("show running-config")
        hostname = conn.find_prompt().replace("#", "").replace(">", "").strip()

    device_info = {
        "hostname":    hostname,
        "ip":          host,
        "device_type": device_type,
        "auditor":     "OtoDenetçi v1.0",
    }
    return config, device_info


def get_config_from_file(path: str) -> tuple[str, dict]:
    with open(path, encoding="utf-8") as f:
        config = f.read()
    device_info = {
        "hostname":    os.path.basename(path),
        "ip":          "N/A (dosya denetimi)",
        "device_type": "cisco_ios",
        "auditor":     "OtoDenetçi v1.0",
    }
    return config, device_info


# ---------------------------------------------------------------------------
# Terminal çıktısı
# ---------------------------------------------------------------------------

SEV_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
STATUS_ICON = {"PASS": "[GEÇTİ]", "FAIL": "[BAŞARISIZ]", "WARN": "[UYARI]"}
SEV_TR = {"CRITICAL": "KRİTİK", "HIGH": "YÜKSEK", "MEDIUM": "ORTA", "LOW": "DÜŞÜK"}


def print_results(results: list[dict]) -> None:
    total = sum(r["score"] for r in results)
    sep = "=" * 65
    print(f"\n{sep}")
    print("  AĞ GÜVENLİK DENETİM SONUÇLARI")
    print(sep)

    for sev in ["CRITICAL", "HIGH", "MEDIUM", "LOW"]:
        group = [r for r in results if r["severity"] == sev]
        if not group:
            continue
        print(f"\n-- {SEV_TR[sev]} --")
        for r in group:
            icon = STATUS_ICON[r["status"]]
            score_str = f"(+{r['score']})" if r["score"] else "(+0)"
            print(f"  {icon} {r['name']:<35} {score_str}")
            if r["status"] != "PASS":
                print(f"       Detay : {r['detail']}")
                if r.get("recommendation"):
                    print(f"       Çözüm : {r['recommendation']}")

    print(f"\n{sep}")
    if total == 0:
        label = "GÜVENLİ"
    elif total <= 20:
        label = "DÜŞÜK RİSK"
    elif total <= 50:
        label = "ORTA RİSK"
    elif total <= 100:
        label = "YÜKSEK RİSK"
    else:
        label = "KRİTİK RİSK"

    passed = sum(1 for r in results if r["status"] == "PASS")
    failed = sum(1 for r in results if r["status"] == "FAIL")
    warned = sum(1 for r in results if r["status"] == "WARN")
    print(f"  Toplam Risk Puanı : {total}")
    print(f"  Risk Seviyesi     : {label}")
    print(f"  Kontroller        : {len(results)} toplam — "
          f"{passed} GEÇTİ / {failed} BAŞARISIZ / {warned} UYARI")
    print(f"{sep}\n")


# ---------------------------------------------------------------------------
# Ana fonksiyon
# ---------------------------------------------------------------------------

def main():
    parser = argparse.ArgumentParser(
        description="Cisco IOS Güvenlik Denetçisi",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__,
    )
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--mock",   action="store_true",
                      help="Dahili mock cihazı kullan (SSH gerekmez)")
    mode.add_argument("--host",   metavar="IP",
                      help="Gerçek cihaz IP adresi")
    mode.add_argument("--config", metavar="DOSYA",
                      help="Kaydedilmiş running-config dosyasını denetle")

    parser.add_argument("--user",     default="admin",     help="SSH kullanıcı adı")
    parser.add_argument("--password", default="",          help="SSH parolası")
    parser.add_argument("--secret",   default="",          help="Enable secret")
    parser.add_argument("--device",   default="cisco_ios", help="Netmiko device_type")
    parser.add_argument("--output",   default="",          help="PDF çıktı yolu (isteğe bağlı)")

    args = parser.parse_args()

    # Konfigürasyonu al
    if args.mock:
        print("[*] MOCK modunda çalışıyor ...")
        config, device_info = get_config_from_mock()
    elif args.host:
        config, device_info = get_config_from_device(
            args.host, args.user, args.password, args.device, args.secret)
    else:
        config, device_info = get_config_from_file(args.config)

    # Kontrolleri çalıştır
    print("[*] 15 güvenlik kontrolü çalıştırılıyor ...")
    results = run_all_checks(config)

    # Terminal çıktısı
    print_results(results)

    # PDF raporu
    if args.output:
        out_path = args.output
    else:
        ts = datetime.now().strftime("%Y%m%d_%H%M%S")
        hostname_safe = device_info["hostname"].replace(" ", "_").replace("/", "-")
        out_path = os.path.join("reports", f"denetim_{hostname_safe}_{ts}.pdf")

    os.makedirs(os.path.dirname(out_path) or ".", exist_ok=True)

    try:
        generate_report(results, device_info, out_path)
        print(f"[+] PDF raporu kaydedildi: {out_path}")
    except ImportError:
        print("[!] reportlab kurulu değil — PDF atlandı. Çalıştır: pip install reportlab")


if __name__ == "__main__":
    main()
