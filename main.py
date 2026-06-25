#!/usr/bin/env python3
import argparse
import os
import sys
from datetime import datetime

from auditor.runner import run_audit
from auditor.report.pdf_generator import generate
from auditor.models import Status, Severity


def parse_args():
    parser = argparse.ArgumentParser(
        description="Auditeur de conformité ANSSI RGS — génère un rapport PDF mappé ISO 27001"
    )
    parser.add_argument(
        "-o", "--output",
        default=f"rapport_audit_{datetime.now().strftime('%Y%m%d_%H%M%S')}.pdf",
        help="Chemin du fichier PDF de sortie (défaut: rapport_audit_<timestamp>.pdf)",
    )
    parser.add_argument(
        "--no-pdf", action="store_true",
        help="Afficher uniquement les résultats dans le terminal, sans générer de PDF",
    )
    parser.add_argument(
        "--severity", choices=["HIGH", "MEDIUM", "LOW"], default=None,
        help="Filtrer l'affichage terminal par sévérité minimale",
    )
    return parser.parse_args()


SEVERITY_ORDER = {Severity.HIGH: 0, Severity.MEDIUM: 1, Severity.LOW: 2}
STATUS_ICON = {
    Status.PASS:  "✓",
    Status.FAIL:  "✗",
    Status.WARN:  "⚠",
    Status.ERROR: "?",
}
STATUS_COLOR = {
    Status.PASS:  "\033[92m",
    Status.FAIL:  "\033[91m",
    Status.WARN:  "\033[93m",
    Status.ERROR: "\033[90m",
}
RESET = "\033[0m"


def print_results(report, min_severity=None):
    categories = {}
    for r in report.results:
        categories.setdefault(r.category, []).append(r)

    for cat, results in categories.items():
        print(f"\n\033[1m── {cat} ──\033[0m")
        for r in results:
            if min_severity and SEVERITY_ORDER[r.severity] > SEVERITY_ORDER[Severity[min_severity]]:
                continue
            color = STATUS_COLOR[r.status]
            icon = STATUS_ICON[r.status]
            print(f"  {color}{icon} [{r.id}] {r.title}{RESET}")
            print(f"      {r.details}")
            if r.status in (Status.FAIL, Status.WARN):
                print(f"      \033[90m→ {r.recommendation}{RESET}")

    print(f"\n{'─' * 55}")
    sc = report.compliance_score
    color = "\033[92m" if sc >= 80 else "\033[93m" if sc >= 50 else "\033[91m"
    print(f"  Score de conformité : {color}{sc}%{RESET}")
    print(f"  PASS: {report.passed}  FAIL: {report.failed}  WARN: {report.warnings}  ERROR: {report.errors}")
    print(f"{'─' * 55}\n")


def main():
    args = parse_args()

    if os.geteuid() != 0:
        print("\033[93m⚠ Certains contrôles nécessitent les droits root (shadow, auditd…)\033[0m\n")

    print("Audit ANSSI RGS en cours…")
    report = run_audit()

    print_results(report, min_severity=args.severity)

    if not args.no_pdf:
        try:
            generate(report, args.output)
            print(f"Rapport PDF généré : {os.path.abspath(args.output)}")
        except ImportError:
            print("reportlab non installé — pip install reportlab")
            sys.exit(1)


if __name__ == "__main__":
    main()
