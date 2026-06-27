"""
Cisco IOS cihazları için güvenlik kontrol fonksiyonları.
Her kontrol, çalışan konfigürasyonu string olarak alır ve şu alanları içeren bir dict döner:
  { name, status (PASS/FAIL/WARN), severity (CRITICAL/HIGH/MEDIUM/LOW),
    score, detail, recommendation }
"""

import re

# ---------------------------------------------------------------------------
# Yardımcı fonksiyonlar
# ---------------------------------------------------------------------------

def _has(config: str, pattern: str, flags=re.IGNORECASE) -> bool:
    return bool(re.search(pattern, config, flags))


def _result(name, status, severity, score, detail, recommendation):
    return dict(name=name, status=status, severity=severity,
                score=score, detail=detail, recommendation=recommendation)


# ---------------------------------------------------------------------------
# 15 Güvenlik Kontrolü
# ---------------------------------------------------------------------------

def check_telnet_disabled(config: str) -> dict:
    """Telnet açık mı? Telnet şifresiz iletişim kurar — kritik risk."""
    if _has(config, r'^\s*transport input.*telnet', re.MULTILINE):
        return _result(
            "Telnet Devre Dışı", "FAIL", "CRITICAL", 40,
            "VTY hatlarında Telnet bağlantısına izin veriliyor (şifresiz iletişim).",
            "Uygula: line vty 0 4 → transport input ssh"
        )
    return _result("Telnet Devre Dışı", "PASS", "CRITICAL", 0,
                   "VTY hatlarında Telnet'e izin verilmiyor.", "")


def check_ssh_version(config: str) -> dict:
    """SSH v1 varsa ortadaki adam (MITM) saldırısına açık. v2 zorunlu."""
    if _has(config, r'ip ssh version 2'):
        return _result("SSH Sürüm 2", "PASS", "HIGH", 0,
                       "SSH sürüm 2 zorunlu kılınmış.", "")
    return _result("SSH Sürüm 2", "FAIL", "HIGH", 20,
                   "SSH v2 yapılandırılmamış — v1 veya SSH yok.",
                   "Uygula: ip ssh version 2")


def check_password_encryption(config: str) -> dict:
    """Parolalar düz metin olarak saklanıyor mu?"""
    if _has(config, r'service password-encryption'):
        return _result("Parola Şifreleme", "PASS", "CRITICAL", 0,
                       "Saklanan parolalar için Tip-7 şifreleme etkin.", "")
    return _result("Parola Şifreleme", "FAIL", "CRITICAL", 40,
                   "Parolalar çalışan konfigürasyonda düz metin olarak saklanıyor.",
                   "Uygula: service password-encryption")


def check_enable_secret(config: str) -> dict:
    """enable password (MD5'siz) yerine enable secret (MD5) kullanılmalı."""
    has_secret = _has(config, r'^enable secret', re.MULTILINE)
    has_plain   = _has(config, r'^enable password', re.MULTILINE)
    if has_secret and not has_plain:
        return _result("Enable Secret", "PASS", "CRITICAL", 0,
                       "enable secret (MD5 ile) yapılandırılmış.", "")
    if has_plain:
        return _result("Enable Secret", "FAIL", "CRITICAL", 40,
                       "enable secret yerine enable password (MD5'siz) bulundu.",
                       "Değiştir: enable secret <güçlü-parola>")
    return _result("Enable Secret", "FAIL", "CRITICAL", 40,
                   "Enable secret yapılandırılmamış — cihazın ayrıcalıklı mod koruması yok.",
                   "Uygula: enable secret <güçlü-parola>")


def check_login_banner(config: str) -> dict:
    """Yasal uyarı banner'ı olmadan yetkisiz erişim iddiasını kanıtlamak zorlaşır."""
    if _has(config, r'^banner (motd|login|exec)', re.MULTILINE):
        return _result("Giriş Banner'ı", "PASS", "MEDIUM", 0,
                       "Uyarı banner'ı yapılandırılmış.", "")
    return _result("Giriş Banner'ı", "FAIL", "MEDIUM", 10,
                   "Giriş/MOTD banner'ı yok — yasal uyarı eksik.",
                   "Uygula: banner motd # Yetkisiz erişim yasaktır #")


def check_console_timeout(config: str) -> dict:
    """Console oturumu timeout'suz bırakılırsa fiziksel erişim tehlike oluşturur."""
    block = re.search(r'line con 0.*?(?=^line|\Z)', config,
                      re.MULTILINE | re.DOTALL)
    if block:
        text = block.group()
        if re.search(r'exec-timeout\s+0\s+0', text):
            return _result("Console Zaman Aşımı", "FAIL", "HIGH", 20,
                           "Console exec-timeout 0 olarak ayarlanmış (hiç zaman aşımı yok).",
                           "Uygula: line con 0 → exec-timeout 5 0")
        if re.search(r'exec-timeout', text):
            return _result("Console Zaman Aşımı", "PASS", "HIGH", 0,
                           "Console zaman aşımı yapılandırılmış.", "")
    return _result("Console Zaman Aşımı", "WARN", "HIGH", 10,
                   "Console exec-timeout bulunamadı — varsayılan (10 dk) geçerli olabilir.",
                   "Açıkça belirtin: exec-timeout 5 0")


def check_vty_timeout(config: str) -> dict:
    """VTY timeout'suz oturum: yönetici gidince hat açık kalır."""
    block = re.search(r'line vty.*?(?=^line|\Z)', config,
                      re.MULTILINE | re.DOTALL)
    if block:
        text = block.group()
        if re.search(r'exec-timeout\s+0\s+0', text):
            return _result("VTY Zaman Aşımı", "FAIL", "HIGH", 20,
                           "VTY exec-timeout 0 olarak ayarlanmış (hiç zaman aşımı yok).",
                           "Uygula: line vty 0 4 → exec-timeout 5 0")
        if re.search(r'exec-timeout', text):
            return _result("VTY Zaman Aşımı", "PASS", "HIGH", 0,
                           "VTY zaman aşımı yapılandırılmış.", "")
    return _result("VTY Zaman Aşımı", "WARN", "HIGH", 10,
                   "VTY exec-timeout açıkça belirtilmemiş.",
                   "Uygula: exec-timeout 5 0")


def check_vty_acl(config: str) -> dict:
    """VTY'ye ACL olmadan dünyanın her yerinden SSH denemesi yapılabilir."""
    block = re.search(r'line vty.*?(?=^line|\Z)', config,
                      re.MULTILINE | re.DOTALL)
    if block and re.search(r'access-class', block.group()):
        return _result("VTY Erişim Listesi", "PASS", "HIGH", 0,
                       "VTY hatlarına ACL uygulanmış.", "")
    return _result("VTY Erişim Listesi", "FAIL", "HIGH", 20,
                   "VTY'de access-class yok — SSH tüm IP adreslerine açık.",
                   "Uygula: access-class <ACL-numarası> in")


def check_snmp_security(config: str) -> dict:
    """SNMPv1/v2c community string'i tahmin edilebilir (public/private)."""
    if _has(config, r'snmp-server community\s+(public|private)\s', re.IGNORECASE):
        return _result("SNMP Güvenliği", "FAIL", "CRITICAL", 40,
                       "Varsayılan SNMP community string'i (public/private) tespit edildi.",
                       "v1/v2c'yi kaldır; SNMPv3 kullan: snmp-server group / user")
    if _has(config, r'snmp-server community', re.IGNORECASE):
        return _result("SNMP Güvenliği", "WARN", "HIGH", 10,
                       "Özel community string'li SNMP v1/v2c — hâlâ şifresiz.",
                       "Kimlik doğrulama+şifreleme ile SNMPv3'e geçin.")
    return _result("SNMP Güvenliği", "PASS", "CRITICAL", 0,
                   "SNMPv1/v2c community string'i tespit edilmedi.", "")


def check_cdp(config: str) -> dict:
    """CDP tüm portlarda aktifse ağ topolojisi sızdırılabilir."""
    if _has(config, r'^no cdp run', re.MULTILINE):
        return _result("CDP Devre Dışı", "PASS", "MEDIUM", 0,
                       "CDP global olarak devre dışı bırakılmış.", "")
    return _result("CDP Devre Dışı", "WARN", "MEDIUM", 10,
                   "CDP çalışıyor — topoloji bilgisi komşu cihazlara sızdırılıyor.",
                   "Uygula: no cdp run  (veya arayüz bazında: no cdp enable)")


def check_ip_source_routing(config: str) -> dict:
    """IP kaynak yönlendirme ile paket yolu manipüle edilebilir."""
    if _has(config, r'no ip source-route'):
        return _result("IP Kaynak Yönlendirme Kapalı", "PASS", "MEDIUM", 0,
                       "IP kaynak yönlendirme devre dışı bırakılmış.", "")
    return _result("IP Kaynak Yönlendirme Kapalı", "FAIL", "MEDIUM", 10,
                   "ip source-route etkin (varsayılan).",
                   "Uygula: no ip source-route")


def check_proxy_arp(config: str) -> dict:
    """Proxy ARP etkin olduğunda ARP spoofing saldırıları kolaylaşır."""
    if _has(config, r'no ip proxy-arp'):
        return _result("Proxy ARP Kapalı", "PASS", "LOW", 0,
                       "Arayüzlerde Proxy ARP devre dışı bırakılmış.", "")
    return _result("Proxy ARP Kapalı", "WARN", "LOW", 5,
                   "Arayüzlerde Proxy ARP etkin olabilir (varsayılan).",
                   "Her arayüz için: no ip proxy-arp")


def check_ntp(config: str) -> dict:
    """NTP olmadan günlük zaman damgaları güvenilmez — adli analiz zorlaşır."""
    if _has(config, r'ntp server'):
        return _result("NTP Yapılandırıldı", "PASS", "MEDIUM", 0,
                       "NTP sunucusu yapılandırılmış.", "")
    return _result("NTP Yapılandırıldı", "FAIL", "MEDIUM", 10,
                   "NTP sunucusu yok — adli analiz için zaman damgaları güvenilmez.",
                   "Uygula: ntp server <ip>")


def check_logging(config: str) -> dict:
    """Merkezi syslog olmadan olaylar kaybolur, SIEM entegrasyonu yapılamaz."""
    if _has(config, r'logging \d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}'):
        return _result("Syslog Yapılandırıldı", "PASS", "MEDIUM", 0,
                       "Uzak syslog sunucusu yapılandırılmış.", "")
    return _result("Syslog Yapılandırıldı", "FAIL", "MEDIUM", 10,
                   "Uzak syslog yok — olaylar SIEM'e iletilemiyor.",
                   "Uygula: logging <syslog-sunucu-ip>")


def check_unused_interfaces(config: str) -> dict:
    """Kapatılmamış boş portlar fiziksel yetkisiz erişim noktası oluşturur."""
    intf_blocks = re.findall(
        r'^(interface \S+)(.*?)(?=^interface|\Z)', config,
        re.MULTILINE | re.DOTALL
    )
    exposed = []
    for name, body in intf_blocks:
        is_loopback = 'Loopback' in name
        has_shutdown = 'shutdown' in body
        has_ip = 'ip address' in body
        has_desc = 'description' in body
        if not is_loopback and not has_shutdown and not has_ip and not has_desc:
            exposed.append(name.strip())
    if exposed:
        return _result("Kullanılmayan Arayüzler Kapalı", "WARN", "LOW", 5,
                       f"Kapatılmamış, muhtemelen kullanılmayan arayüzler: {', '.join(exposed[:5])}",
                       "Uygula: interface <ad> → shutdown")
    return _result("Kullanılmayan Arayüzler Kapalı", "PASS", "LOW", 0,
                   "Açıkta kalmış kullanılmayan arayüz tespit edilmedi.", "")


# ---------------------------------------------------------------------------
# Tüm kontrolleri çalıştır
# ---------------------------------------------------------------------------

ALL_CHECKS = [
    check_telnet_disabled,
    check_ssh_version,
    check_password_encryption,
    check_enable_secret,
    check_login_banner,
    check_console_timeout,
    check_vty_timeout,
    check_vty_acl,
    check_snmp_security,
    check_cdp,
    check_ip_source_routing,
    check_proxy_arp,
    check_ntp,
    check_logging,
    check_unused_interfaces,
]


def run_all_checks(config: str) -> list[dict]:
    return [check(config) for check in ALL_CHECKS]
