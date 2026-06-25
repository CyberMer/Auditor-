import socket
from datetime import datetime
from auditor.models import AuditReport
from auditor.checks import system, ssh, network, logging_checks


def run_audit() -> AuditReport:
    hostname = socket.getfqdn()
    report = AuditReport(hostname=hostname, date=datetime.now())

    for module in (system, ssh, network, logging_checks):
        report.results.extend(module.run_all())

    return report
