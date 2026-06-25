# TODO — ANSSI RGS Auditor

## En cours
- [ ] Mode audit distant via SSH (--host user@server)

## À faire
- [ ] Ajouter les checks de mise à jour automatique (unattended-upgrades)
- [ ] Vérifier les permissions des fichiers cron (/etc/cron.d, /etc/crontab)
- [ ] Détecter les services inutiles en cours d'exécution
- [ ] Ajouter un check sur la version de l'OS et les patchs de sécurité disponibles
- [ ] Ajouter un check NIS2 (directive EU 2022/2555) en complément ISO 27001
- [ ] Mode JSON en sortie (--output-json) pour intégration CI/CD
- [ ] Support multi-hôtes (audit de plusieurs machines en parallèle)
- [ ] Comparaison entre deux rapports (delta d'une semaine à l'autre)

## Fait ✓
- [x] Checks SSH (root login, ciphers, timeout, MaxAuthTries…)
- [x] Checks système (ASLR, UID 0, shadow, core dumps…)
- [x] Checks réseau (firewall, ports, ICMP redirects, SYN cookies…)
- [x] Checks journalisation (auditd, rsyslog, logrotate…)
- [x] Rapport PDF avec score de conformité
- [x] Mapping ISO 27001:2022
- [x] Affichage terminal coloré avec recommandations
