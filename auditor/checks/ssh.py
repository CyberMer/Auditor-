import os
from typing import List, Dict
from auditor.models import CheckResult, Status, Severity

CATEGORY = "SSH"
SSHD_CONFIG = "/etc/ssh/sshd_config"

STRONG_CIPHERS = {
    "aes256-gcm@openssh.com", "aes128-gcm@openssh.com",
    "chacha20-poly1305@openssh.com", "aes256-ctr", "aes192-ctr", "aes128-ctr",
}
WEAK_CIPHERS = {"3des-cbc", "aes128-cbc", "aes192-cbc", "aes256-cbc", "arcfour", "blowfish-cbc"}


def _parse_sshd_config() -> Dict[str, str]:
    config: Dict[str, str] = {}
    try:
        with open(SSHD_CONFIG) as f:
            for line in f:
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                parts = line.split(None, 1)
                if len(parts) == 2:
                    config[parts[0].lower()] = parts[1]
    except FileNotFoundError:
        pass
    return config


def check_root_login() -> CheckResult:
    config = _parse_sshd_config()
    value = config.get("permitrootlogin", "yes").lower()
    if value in ("no", "prohibit-password"):
        status = Status.PASS
        details = f"PermitRootLogin = {value}"
    else:
        status = Status.FAIL
        details = f"PermitRootLogin = {value} (connexion root autorisée)"
    return CheckResult(
        id="RGS-SSH-001",
        title="Connexion SSH root désactivée",
        status=status,
        details=details,
        recommendation="Définir 'PermitRootLogin no' dans /etc/ssh/sshd_config",
        iso27001_controls=["A.8.2", "A.8.5"],
        severity=Severity.HIGH,
        category=CATEGORY,
    )


def check_password_auth() -> CheckResult:
    config = _parse_sshd_config()
    value = config.get("passwordauthentication", "yes").lower()
    if value == "no":
        status = Status.PASS
        details = "Authentification par mot de passe SSH désactivée"
    else:
        status = Status.WARN
        details = "PasswordAuthentication = yes — authentification par clé recommandée"
    return CheckResult(
        id="RGS-SSH-002",
        title="Authentification SSH par clé uniquement",
        status=status,
        details=details,
        recommendation="Définir 'PasswordAuthentication no' dans /etc/ssh/sshd_config",
        iso27001_controls=["A.8.5"],
        severity=Severity.HIGH,
        category=CATEGORY,
    )


def check_max_auth_tries() -> CheckResult:
    config = _parse_sshd_config()
    raw = config.get("maxauthtries", "6")
    try:
        value = int(raw)
    except ValueError:
        value = 6
    if value <= 3:
        status = Status.PASS
        details = f"MaxAuthTries = {value} (≤ 3)"
    else:
        status = Status.FAIL
        details = f"MaxAuthTries = {value} (> 3)"
    return CheckResult(
        id="RGS-SSH-003",
        title="Nombre maximal de tentatives d'authentification",
        status=status,
        details=details,
        recommendation="Définir 'MaxAuthTries 3' dans /etc/ssh/sshd_config",
        iso27001_controls=["A.8.5"],
        severity=Severity.MEDIUM,
        category=CATEGORY,
    )


def check_idle_timeout() -> CheckResult:
    config = _parse_sshd_config()
    interval = config.get("clientaliveinterval", "0")
    count = config.get("clientalivecountmax", "3")
    try:
        timeout_sec = int(interval) * int(count)
    except ValueError:
        timeout_sec = 0
    if 0 < timeout_sec <= 900:
        status = Status.PASS
        details = f"Timeout inactivité SSH : {timeout_sec}s (ClientAliveInterval={interval}, ClientAliveCountMax={count})"
    elif timeout_sec == 0:
        status = Status.FAIL
        details = "Aucun timeout d'inactivité SSH configuré"
    else:
        status = Status.WARN
        details = f"Timeout inactivité SSH : {timeout_sec}s (> 15 min recommandé)"
    return CheckResult(
        id="RGS-SSH-004",
        title="Timeout d'inactivité SSH",
        status=status,
        details=details,
        recommendation="Définir 'ClientAliveInterval 300' et 'ClientAliveCountMax 3' dans sshd_config",
        iso27001_controls=["A.8.5", "A.8.9"],
        severity=Severity.MEDIUM,
        category=CATEGORY,
    )


def check_x11_forwarding() -> CheckResult:
    config = _parse_sshd_config()
    value = config.get("x11forwarding", "yes").lower()
    if value == "no":
        status = Status.PASS
        details = "X11Forwarding désactivé"
    else:
        status = Status.WARN
        details = "X11Forwarding activé — surface d'attaque inutile sur un serveur"
    return CheckResult(
        id="RGS-SSH-005",
        title="X11 Forwarding SSH désactivé",
        status=status,
        details=details,
        recommendation="Définir 'X11Forwarding no' dans /etc/ssh/sshd_config",
        iso27001_controls=["A.8.9"],
        severity=Severity.LOW,
        category=CATEGORY,
    )


def check_empty_passwords_ssh() -> CheckResult:
    config = _parse_sshd_config()
    value = config.get("permitemptypasswords", "no").lower()
    if value == "no":
        status = Status.PASS
        details = "PermitEmptyPasswords = no"
    else:
        status = Status.FAIL
        details = "PermitEmptyPasswords = yes — connexions sans mot de passe autorisées"
    return CheckResult(
        id="RGS-SSH-006",
        title="Interdiction des mots de passe vides SSH",
        status=status,
        details=details,
        recommendation="Définir 'PermitEmptyPasswords no' dans /etc/ssh/sshd_config",
        iso27001_controls=["A.8.5"],
        severity=Severity.HIGH,
        category=CATEGORY,
    )


def check_ssh_ciphers() -> CheckResult:
    config = _parse_sshd_config()
    ciphers_line = config.get("ciphers", "")
    if not ciphers_line:
        status = Status.WARN
        details = "Ciphers non explicitement configurés — chiffrement par défaut OpenSSH utilisé"
        recommendation = "Définir explicitement les ciphers forts dans sshd_config"
    else:
        active = {c.strip() for c in ciphers_line.split(",")}
        weak_found = active & WEAK_CIPHERS
        if weak_found:
            status = Status.FAIL
            details = f"Algorithmes faibles détectés : {', '.join(sorted(weak_found))}"
        else:
            status = Status.PASS
            details = f"Ciphers configurés : {ciphers_line}"
        recommendation = (
            "Ciphers chacha20-poly1305@openssh.com,aes256-gcm@openssh.com,"
            "aes128-gcm@openssh.com,aes256-ctr,aes192-ctr,aes128-ctr"
        )
    return CheckResult(
        id="RGS-SSH-007",
        title="Algorithmes de chiffrement SSH",
        status=status,
        details=details,
        recommendation=recommendation,
        iso27001_controls=["A.8.24"],
        severity=Severity.HIGH,
        category=CATEGORY,
    )


def check_log_level() -> CheckResult:
    config = _parse_sshd_config()
    value = config.get("loglevel", "INFO").upper()
    if value in ("VERBOSE", "DEBUG", "DEBUG1", "DEBUG2", "DEBUG3"):
        status = Status.WARN
        details = f"LogLevel = {value} — niveau trop verbeux pour la production"
    elif value == "INFO":
        status = Status.PASS
        details = "LogLevel = INFO"
    else:
        status = Status.WARN
        details = f"LogLevel = {value} — vérifier la couverture de journalisation"
    return CheckResult(
        id="RGS-SSH-008",
        title="Niveau de journalisation SSH",
        status=status,
        details=details,
        recommendation="Définir 'LogLevel VERBOSE' pour la traçabilité des connexions par clé",
        iso27001_controls=["A.8.15"],
        severity=Severity.LOW,
        category=CATEGORY,
    )


def run_all() -> List[CheckResult]:
    return [
        check_root_login(),
        check_password_auth(),
        check_max_auth_tries(),
        check_idle_timeout(),
        check_x11_forwarding(),
        check_empty_passwords_ssh(),
        check_ssh_ciphers(),
        check_log_level(),
    ]
