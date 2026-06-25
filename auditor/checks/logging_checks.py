import os
import subprocess
from typing import List
from auditor.models import CheckResult, Status, Severity

CATEGORY = "Journalisation"


def _service_active(name: str) -> bool:
    try:
        out = subprocess.check_output(
            ["systemctl", "is-active", name], stderr=subprocess.DEVNULL
        ).decode().strip()
        return out == "active"
    except Exception:
        return False


def _file_exists(path: str) -> bool:
    return os.path.exists(path)


def _read(path: str) -> str:
    try:
        with open(path) as f:
            return f.read()
    except Exception:
        return ""


def check_syslog() -> CheckResult:
    rsyslog = _service_active("rsyslog")
    syslog = _service_active("syslog")
    journald = _service_active("systemd-journald")

    if rsyslog:
        status = Status.PASS
        details = "rsyslog actif"
    elif syslog:
        status = Status.PASS
        details = "syslog actif"
    elif journald:
        status = Status.WARN
        details = "Seul systemd-journald actif — logs non persistés sur réseau"
    else:
        status = Status.FAIL
        details = "Aucun service de journalisation système détecté"
    return CheckResult(
        id="RGS-LOG-001",
        title="Service de journalisation système actif",
        status=status,
        details=details,
        recommendation="Installer et activer rsyslog : apt install rsyslog && systemctl enable rsyslog",
        iso27001_controls=["A.8.15", "A.8.16"],
        severity=Severity.HIGH,
        category=CATEGORY,
    )


def check_auditd() -> CheckResult:
    active = _service_active("auditd")
    if active:
        status = Status.PASS
        details = "auditd actif"
    else:
        status = Status.FAIL
        details = "auditd inactif ou absent"
    return CheckResult(
        id="RGS-LOG-002",
        title="Démon d'audit noyau (auditd)",
        status=status,
        details=details,
        recommendation="apt install auditd && systemctl enable auditd && systemctl start auditd",
        iso27001_controls=["A.8.15", "A.8.16"],
        severity=Severity.HIGH,
        category=CATEGORY,
    )


def check_audit_rules() -> CheckResult:
    rules_dirs = ["/etc/audit/rules.d/", "/etc/audit/audit.rules"]
    rules_content = ""
    for path in rules_dirs:
        if os.path.isdir(path):
            for f in os.listdir(path):
                rules_content += _read(os.path.join(path, f))
        else:
            rules_content += _read(path)

    key_rules = {
        "privileged commands": "-a always,exit" in rules_content and "privileged" in rules_content,
        "user/group modifications": "/etc/passwd" in rules_content or "/etc/shadow" in rules_content,
        "sudo usage": "sudo" in rules_content or "-F key=priv_esc" in rules_content,
        "login/logout": "logins" in rules_content or "-F key=logins" in rules_content,
    }
    missing = [k for k, v in key_rules.items() if not v]

    if not rules_content.strip():
        status = Status.FAIL
        details = "Aucune règle d'audit configurée"
    elif missing:
        status = Status.WARN
        details = f"Règles d'audit incomplètes — manquants : {', '.join(missing)}"
    else:
        status = Status.PASS
        details = "Règles d'audit couvrant les événements critiques"
    return CheckResult(
        id="RGS-LOG-003",
        title="Règles d'audit système (auditd rules)",
        status=status,
        details=details,
        recommendation="Configurer des règles dans /etc/audit/rules.d/ pour surveiller les accès privilégiés, les modifications de comptes et les connexions",
        iso27001_controls=["A.8.15", "A.8.16"],
        severity=Severity.MEDIUM,
        category=CATEGORY,
    )


def check_log_files() -> CheckResult:
    critical_logs = ["/var/log/auth.log", "/var/log/syslog", "/var/log/secure", "/var/log/messages"]
    found = [p for p in critical_logs if _file_exists(p)]
    missing = [p for p in critical_logs if not _file_exists(p)]

    if len(found) >= 2:
        status = Status.PASS
        details = f"Fichiers de logs présents : {', '.join(found)}"
    elif found:
        status = Status.WARN
        details = f"Fichiers de logs limités : {', '.join(found)} | Absents : {', '.join(missing)}"
    else:
        status = Status.FAIL
        details = "Aucun fichier de log critique trouvé dans /var/log/"
    return CheckResult(
        id="RGS-LOG-004",
        title="Présence des fichiers de logs critiques",
        status=status,
        details=details,
        recommendation="Vérifier la configuration rsyslog et la persistance des logs journald",
        iso27001_controls=["A.8.15"],
        severity=Severity.MEDIUM,
        category=CATEGORY,
    )


def check_logrotate() -> CheckResult:
    config_exists = _file_exists("/etc/logrotate.conf")
    d_exists = os.path.isdir("/etc/logrotate.d") and len(os.listdir("/etc/logrotate.d")) > 0
    if config_exists and d_exists:
        status = Status.PASS
        details = "logrotate configuré (/etc/logrotate.conf + /etc/logrotate.d/)"
    elif config_exists:
        status = Status.WARN
        details = "logrotate présent mais /etc/logrotate.d/ vide"
    else:
        status = Status.FAIL
        details = "logrotate absent ou non configuré"
    return CheckResult(
        id="RGS-LOG-005",
        title="Rotation des logs (logrotate)",
        status=status,
        details=details,
        recommendation="Installer logrotate et configurer une rétention minimale de 90 jours",
        iso27001_controls=["A.8.15"],
        severity=Severity.LOW,
        category=CATEGORY,
    )


def run_all() -> List[CheckResult]:
    return [
        check_syslog(),
        check_auditd(),
        check_audit_rules(),
        check_log_files(),
        check_logrotate(),
    ]
