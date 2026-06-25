import subprocess
from typing import List
from auditor.models import CheckResult, Status, Severity

CATEGORY = "Réseau"


def _run(cmd: List[str]) -> str:
    try:
        return subprocess.check_output(cmd, stderr=subprocess.DEVNULL).decode()
    except Exception:
        return ""


def _sysctl(key: str) -> str:
    return _run(["sysctl", "-n", key]).strip()


def check_firewall() -> CheckResult:
    ufw = _run(["ufw", "status"])
    nft = _run(["nft", "list", "ruleset"])
    iptables = _run(["iptables", "-L", "-n"])
    firewalld = _run(["firewall-cmd", "--state"])

    if "Status: active" in ufw:
        status = Status.PASS
        details = "UFW actif"
    elif nft and "chain" in nft:
        status = Status.PASS
        details = "nftables actif avec des règles"
    elif firewalld.strip() == "running":
        status = Status.PASS
        details = "firewalld actif"
    elif iptables and "Chain INPUT" in iptables and "DROP" in iptables:
        status = Status.PASS
        details = "iptables actif avec politique DROP"
    elif iptables and "Chain INPUT" in iptables:
        status = Status.WARN
        details = "iptables présent mais politique ACCEPT par défaut"
    else:
        status = Status.FAIL
        details = "Aucun pare-feu actif détecté (ufw, nftables, firewalld, iptables)"
    return CheckResult(
        id="RGS-NET-001",
        title="Pare-feu actif",
        status=status,
        details=details,
        recommendation="Activer et configurer un pare-feu (ufw enable ou nftables)",
        iso27001_controls=["A.8.20", "A.8.21"],
        severity=Severity.HIGH,
        category=CATEGORY,
    )


def check_open_ports() -> CheckResult:
    output = _run(["ss", "-tlnp"])
    if not output:
        output = _run(["netstat", "-tlnp"])

    lines = [l for l in output.splitlines() if "LISTEN" in l]
    ports = []
    for line in lines:
        parts = line.split()
        for part in parts:
            if ":" in part:
                port = part.rsplit(":", 1)[-1]
                if port.isdigit():
                    ports.append(port)
                    break

    risky = {"21", "23", "25", "110", "143", "512", "513", "514"}
    found_risky = set(ports) & risky

    if found_risky:
        status = Status.FAIL
        details = f"Ports à risque ouverts : {', '.join(sorted(found_risky))} | Tous ports : {', '.join(sorted(set(ports)))}"
    elif ports:
        status = Status.PASS
        details = f"Ports ouverts : {', '.join(sorted(set(ports)))} — aucun port à risque connu"
    else:
        status = Status.WARN
        details = "Impossible de lister les ports ouverts"
    return CheckResult(
        id="RGS-NET-002",
        title="Inventaire des ports en écoute",
        status=status,
        details=details,
        recommendation="Fermer les ports inutiles (FTP:21, Telnet:23, rsh:512-514)",
        iso27001_controls=["A.8.20", "A.8.21"],
        severity=Severity.HIGH,
        category=CATEGORY,
    )


def check_icmp_redirects() -> CheckResult:
    accept = _sysctl("net.ipv4.conf.all.accept_redirects")
    send = _sysctl("net.ipv4.conf.all.send_redirects")
    issues = []
    if accept != "0":
        issues.append(f"accept_redirects = {accept}")
    if send != "0":
        issues.append(f"send_redirects = {send}")

    if not issues:
        status = Status.PASS
        details = "ICMP redirects désactivés (accept=0, send=0)"
    else:
        status = Status.FAIL
        details = "ICMP redirects actifs : " + ", ".join(issues)
    return CheckResult(
        id="RGS-NET-003",
        title="Désactivation des ICMP redirects",
        status=status,
        details=details,
        recommendation="net.ipv4.conf.all.accept_redirects=0 et send_redirects=0 dans /etc/sysctl.conf",
        iso27001_controls=["A.8.20"],
        severity=Severity.MEDIUM,
        category=CATEGORY,
    )


def check_ipv6() -> CheckResult:
    value = _sysctl("net.ipv6.conf.all.disable_ipv6")
    if value == "1":
        status = Status.PASS
        details = "IPv6 désactivé sur toutes les interfaces"
    else:
        status = Status.WARN
        details = "IPv6 activé — s'assurer qu'il est filtré si non utilisé"
    return CheckResult(
        id="RGS-NET-004",
        title="IPv6 (si non utilisé)",
        status=status,
        details=details,
        recommendation="Si IPv6 non utilisé : net.ipv6.conf.all.disable_ipv6=1 dans /etc/sysctl.conf",
        iso27001_controls=["A.8.20", "A.8.22"],
        severity=Severity.LOW,
        category=CATEGORY,
    )


def check_rp_filter() -> CheckResult:
    value = _sysctl("net.ipv4.conf.all.rp_filter")
    if value == "1":
        status = Status.PASS
        details = "Reverse Path Filtering activé (rp_filter = 1)"
    elif value == "2":
        status = Status.WARN
        details = "Reverse Path Filtering en mode loose (rp_filter = 2)"
    else:
        status = Status.FAIL
        details = f"Reverse Path Filtering désactivé (rp_filter = {value or 'non défini'})"
    return CheckResult(
        id="RGS-NET-005",
        title="Reverse Path Filtering (anti-spoofing)",
        status=status,
        details=details,
        recommendation="net.ipv4.conf.all.rp_filter=1 dans /etc/sysctl.conf",
        iso27001_controls=["A.8.20"],
        severity=Severity.MEDIUM,
        category=CATEGORY,
    )


def check_syncookies() -> CheckResult:
    value = _sysctl("net.ipv4.tcp_syncookies")
    if value == "1":
        status = Status.PASS
        details = "SYN Cookies activés (protection anti-SYN flood)"
    else:
        status = Status.FAIL
        details = f"SYN Cookies désactivés (tcp_syncookies = {value or '0'})"
    return CheckResult(
        id="RGS-NET-006",
        title="Protection SYN flood (TCP SYN Cookies)",
        status=status,
        details=details,
        recommendation="net.ipv4.tcp_syncookies=1 dans /etc/sysctl.conf",
        iso27001_controls=["A.8.20"],
        severity=Severity.MEDIUM,
        category=CATEGORY,
    )


def run_all() -> List[CheckResult]:
    return [
        check_firewall(),
        check_open_ports(),
        check_icmp_redirects(),
        check_ipv6(),
        check_rp_filter(),
        check_syncookies(),
    ]
