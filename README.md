# ANSSI RGS Auditor

Script Python qui audite la configuration d'une machine Linux et génère un rapport PDF de conformité.

Les contrôles sont basés sur les recommandations ANSSI RGS et mappés aux exigences ISO 27001:2022.

---

## Ce que ça vérifie

- **SSH** : root login, authentification par clé, timeout, algorithmes de chiffrement...
- **Système** : mots de passe, ASLR, permissions sur /etc/shadow, core dumps...
- **Réseau** : pare-feu, ports ouverts, ICMP redirects, SYN cookies...
- **Journalisation** : auditd, rsyslog, logrotate...

Au total : 27 contrôles, un score de conformité en %, et un rapport PDF avec les recommandations.

---

## Installation

```bash
pip install reportlab --break-system-packages
```

---

## Utilisation

```bash
# Audit simple avec rapport PDF
sudo python3 main.py -o rapport.pdf

# Affichage terminal seulement, sans PDF
sudo python3 main.py --no-pdf

# Filtrer uniquement les contrôles critiques
sudo python3 main.py --severity HIGH
```

> Le `sudo` est recommandé pour accéder à `/etc/shadow` et aux services système.

---

## Structure

```
main.py                   point d'entrée
auditor/
  checks/
    system.py             contrôles système
    ssh.py                contrôles SSH
    network.py            contrôles réseau
    logging_checks.py     contrôles journalisation
  report/
    pdf_generator.py      génération du rapport PDF
  models.py               structures de données
  runner.py               orchestration
```
