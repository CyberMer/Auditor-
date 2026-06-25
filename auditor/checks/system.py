import os
import subprocess
from typing import List
from auditor.models import CheckResult, Status, Severity


CATEGORY = "Système"


def _read(path: str) -> str:
    try:
        with open(path) as f:
            return f.read()
    except (PermissionError, FileNotFoundError):
        return ""


def _sysctl(key: str) -> str:
    try:
        return subprocess.check_output(["sysctl", "-n", key], stderr=subprocess.DEVNULL).decode().strip()
    except Exception:
        return ""


def check_password_max_age() -> CheckResult:
    content = _read("/etc/login.defs")
    value = None
    for line in content.splitlines():
        if line.strip().startswith("PASS_MAX_DAYS"):
            parts = line.split()
            if len(parts) >= 2:
                value = int(parts[1])
    if value is None:
        status, details = Status.ERROR, "PASS_MAX_DAYS non trouvé dans /etc/login.defs"
    elif value <= 90:
        status, details = Status.PASS, f"PASS_MAX_DAYS = {value} jours (≤ 90)"
    else:
        status, details = Status.FAIL, f"PASS_MAX_DAYS = {value} jours (> 90)"
    return CheckResult(
        id="RGS-SYS-001",
        title="Durée de validité des mots de passe",
        status=status,
        details=details,
        recommendation="Définir PASS_MAX_DAYS 90 dans /etc/login.defs",
        iso27001_controls=["A.8.5"],
        severity=Severity.MEDIUM,
        category=CATEGORY,
    )


def check_password_min_length() -> CheckResult:
    content = _read("/etc/login.defs")
    value = None
    for line in content.splitlines():
        if line.strip().startswith("PASS_MIN_LEN"):
            parts = line.split()
            if len(parts) >= 2:
                value = int(parts[1])

    pwquality = _read("/etc/security/pwquality.conf")
    for line in pwquality.splitlines():
        if line.strip().startswith("minlen"):
            parts = line.replace("=", " ").split()
            if len(parts) >= 2:
                value = int(parts[1])

    if value is None:
        status, details = Status.WARN, "Longueur minimale non configurée explicitement"
    elif value >= 12:
        status, details = Status.PASS, f"Longueur minimale = {value} caractères (≥ 12)"
    else:
        status, details = Status.FAIL, f"Longueur minimale = {value} caractères (< 12)"
    return CheckResult(
        id="RGS-SYS-002",
        title="Longueur minimale des mots de passe",
        status=status,
        details=details,
        recommendation="Configurer minlen = 12 dans /etc/security/pwquality.conf",
        iso27001_controls=["A.8.5"],
        severity=Severity.HIGH,
        category=CATEGORY,
    )


def check_empty_passwords() -> CheckResult:
    content = _read("/etc/shadow")
    if not content:
        return CheckResult(
            id="RGS-SYS-003",
            title="Comptes sans mot de passe",
            status=Status.ERROR,
            details="Impossible de lire /etc/shadow (droits insuffisants)",
            recommendation="Exécuter le script en tant que root",
            iso27001_controls=["A.8.5"],
            severity=Severity.HIGH,
            category=CATEGORY,
        )
    empty = [line.split(":")[0] for line in content.splitlines() if len(line.split(":")) > 1 and line.split(":")[1] == ""]
    if empty:
        status = Status.FAIL
        details = f"Comptes sans mot de passe : {', '.join(empty)}"
    else:
        status = Status.PASS
        details = "Aucun compte sans mot de passe détecté"
    return CheckResult(
        id="RGS-SYS-003",
        title="Comptes sans mot de passe",
        status=status,
        details=details,
        recommendation="Désactiver ou supprimer les comptes sans mot de passe",
        iso27001_controls=["A.8.3", "A.8.5"],
        severity=Severity.HIGH,
        category=CATEGORY,
    )


def check_uid_zero() -> CheckResult:
    content = _read("/etc/passwd")
    uid0 = [line.split(":")[0] for line in content.splitlines() if len(line.split(":")) > 2 and line.split(":")[2] == "0"]
    uid0 = [u for u in uid0 if u != "root"]
    if uid0:
        status = Status.FAIL
        details = f"Comptes avec UID 0 hors root : {', '.join(uid0)}"
    else:
        status = Status.PASS
        details = "Seul root possède l'UID 0"
    return CheckResult(
        id="RGS-SYS-004",
        title="Unicité de l'UID 0 (root)",
        status=status,
        details=details,
        recommendation="Supprimer ou modifier les comptes avec UID 0 autres que root",
        iso27001_controls=["A.8.2", "A.8.3"],
        severity=Severity.HIGH,
        category=CATEGORY,
    )


def check_shadow_permissions() -> CheckResult:
    path = "/etc/shadow"
    try:
        mode = oct(os.stat(path).st_mode)[-3:]
        if mode in ("000", "640"):
            status = Status.PASS
            details = f"/etc/shadow permissions : {mode}"
        else:
            status = Status.FAIL
            details = f"/etc/shadow permissions : {mode} (attendu : 000 ou 640)"
    except FileNotFoundError:
        status = Status.ERROR
        details = "/etc/shadow introuvable"
    return CheckResult(
        id="RGS-SYS-005",
        title="Permissions sur /etc/shadow",
        status=status,
        details=details,
        recommendation="chmod 000 /etc/shadow ou chmod 640 /etc/shadow",
        iso27001_controls=["A.8.3", "A.8.9"],
        severity=Severity.HIGH,
        category=CATEGORY,
    )


def check_aslr() -> CheckResult:
    value = _sysctl("kernel.randomize_va_space")
    if value == "2":
        status = Status.PASS
        details = "ASLR activé (kernel.randomize_va_space = 2)"
    elif value == "1":
        status = Status.WARN
        details = "ASLR partiellement activé (kernel.randomize_va_space = 1)"
    elif value == "0":
        status = Status.FAIL
        details = "ASLR désactivé (kernel.randomize_va_space = 0)"
    else:
        status = Status.ERROR
        details = "Impossible de lire kernel.randomize_va_space"
    return CheckResult(
        id="RGS-SYS-006",
        title="ASLR (Address Space Layout Randomization)",
        status=status,
        details=details,
        recommendation="echo 'kernel.randomize_va_space=2' >> /etc/sysctl.conf && sysctl -p",
        iso27001_controls=["A.8.8", "A.8.9"],
        severity=Severity.MEDIUM,
        category=CATEGORY,
    )


def check_core_dumps() -> CheckResult:
    content = _read("/etc/security/limits.conf")
    disabled = any("* hard core 0" in line or "* soft core 0" in line for line in content.splitlines() if not line.strip().startswith("#"))
    sysctl_val = _sysctl("kernel.core_pattern")
    if disabled:
        status = Status.PASS
        details = "Core dumps désactivés dans /etc/security/limits.conf"
    else:
        status = Status.FAIL
        details = "Core dumps non restreints (kernel.core_pattern: {})".format(sysctl_val or "non défini")
    return CheckResult(
        id="RGS-SYS-007",
        title="Désactivation des core dumps",
        status=status,
        details=details,
        recommendation="Ajouter '* hard core 0' et '* soft core 0' dans /etc/security/limits.conf",
        iso27001_controls=["A.8.9"],
        severity=Severity.MEDIUM,
        category=CATEGORY,
    )


def check_ip_forwarding() -> CheckResult:
    value = _sysctl("net.ipv4.ip_forward")
    if value == "0":
        status = Status.PASS
        details = "IP forwarding désactivé (net.ipv4.ip_forward = 0)"
    elif value == "1":
        status = Status.WARN
        details = "IP forwarding activé — justifié uniquement sur un routeur/gateway"
    else:
        status = Status.ERROR
        details = "Impossible de lire net.ipv4.ip_forward"
    return CheckResult(
        id="RGS-SYS-008",
        title="IP Forwarding",
        status=status,
        details=details,
        recommendation="echo 'net.ipv4.ip_forward=0' >> /etc/sysctl.conf && sysctl -p",
        iso27001_controls=["A.8.20", "A.8.22"],
        severity=Severity.MEDIUM,
        category=CATEGORY,
    )


def run_all() -> List[CheckResult]:
    return [
        check_password_max_age(),
        check_password_min_length(),
        check_empty_passwords(),
        check_uid_zero(),
        check_shadow_permissions(),
        check_aslr(),
        check_core_dumps(),
        check_ip_forwarding(),
    ]
