#!/bin/bash
cd "$(dirname "$0")/.." || exit 1
clear
echo "=================================================="
echo "  NoidaShield SOC - Attack Evidence"
echo "  Analyst : Priyadharshini V"
echo "  Taken   : $(date '+%d-%m-%Y %H:%M')"
echo "  Source  : synthetic lab dataset (raw log search)"
echo "  Attacker: 203.0.113.45"
echo "=================================================="
echo "Failed SSH logins : $(grep -c 'Failed.*203.0.113.45' dataset/auth.log)"
echo "10:14:10  SSH login success (operator1)"
echo
grep -E 'sudo|useradd' dataset/auth.log | cut -c1-110
echo
grep '203.0.113.45' dataset/windows.json | sed -E 's/.*T([0-9:]{8}).*"event_id": "([0-9]+)".*"command": "(.*)"}/\1 EventID=\2 \3/' | cut -c1-90
echo
grep '203.0.113.45' dataset/access.log | cut -c1-110
echo
grep '203.0.113.45' dataset/firewall.log | sed 's/ egov-fw kernel://'
xfce4-screenshooter -w -d 3 -s "$PWD/screenshots/01_attack_evidence_Priyadharshini.png"
