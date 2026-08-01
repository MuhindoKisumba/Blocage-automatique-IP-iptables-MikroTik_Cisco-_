# =========================================================
#  BLOCAGE AUTOMATIQUE IP (LINUX IPTABLES + MIKROTIK + CISCO)
# - Récupère IP malveillantes depuis PostgreSQL
# - Bloque automatiquement
# - Compatible SOC / SIEM
# =========================================================


# =========================================================
# 1. SCRIPT LINUX (IPTABLES)
# =========================================================
#!/bin/bash

DB="security_db"
USER="postgres"

IPS=$(psql -U $USER -d $DB -t -c "
SELECT DISTINCT ip_source 
FROM alertes_intrusion 
WHERE gravite='CRITIQUE'
AND date_alerte > NOW() - INTERVAL '10 minutes';
")

for ip in $IPS; do
    echo "[+] Blocage IP : $ip"

    # Vérifier si déjà bloquée
    iptables -C INPUT -s $ip -j DROP 2>/dev/null
    if [ $? -ne 0 ]; then
        iptables -A INPUT -s $ip -j DROP
    fi
done


# =========================================================
# 2. PERSISTANCE IPTABLES
# =========================================================
iptables-save > /etc/iptables/rules.v4


# =========================================================
# 3. SCRIPT MIKROTIK (ROUTEROS API / SSH)
# =========================================================
# À exécuter via SSH ou API

:foreach ip in=[/tool fetch url="http://server/ips.txt" as-value output=user] do={
    /ip firewall address-list add list=blacklist address=$ip timeout=1d;
    /ip firewall filter add chain=input src-address=$ip action=drop comment="AUTO-BLOCK";
}


# =========================================================
# 4. SCRIPT CISCO (ACL AUTOMATIQUE)
# =========================================================
# Exemple Cisco IOS

configure terminal

ip access-list extended AUTO-BLOCK
deny ip host 185.100.87.1 any
deny ip host 192.168.1.200 any

permit ip any any

interface GigabitEthernet0/1
ip access-group AUTO-BLOCK in

end
write memory


# =========================================================
# 5. VERSION DYNAMIQUE CISCO (VIA SCRIPT SSH)
# =========================================================
#!/bin/bash

IPS=$(psql -U postgres -d security_db -t -c "
SELECT DISTINCT ip_source 
FROM alertes_intrusion 
WHERE gravite='CRITIQUE';
")

for ip in $IPS; do
    ssh admin@cisco-router <<EOF
configure terminal
ip access-list extended AUTO-BLOCK
deny ip host $ip any
end
write memory
EOF
done


# =========================================================
# 6. AUTOMATISATION (CRON)
# =========================================================
# Toutes les 5 minutes
*/5 * * * * /root/block_ips.sh


# =========================================================
# 7. LOG DES BLOQUAGES
# =========================================================
echo "$(date) - Blocage exécuté" >> /var/log/block_ips.log


# =========================================================
# 8. OPTION : DÉBLOCAGE AUTOMATIQUE (APRÈS 24H)
# =========================================================
iptables -L INPUT --line-numbers | grep DROP

# Exemple suppression règle
iptables -D INPUT <NUMERO_REGLE>


# =========================================================
# 9. BONUS : EXPORT IP POUR MIKROTIK / API
# =========================================================
psql -U postgres -d security_db -c "
COPY (
    SELECT DISTINCT ip_source 
    FROM alertes_intrusion
    WHERE gravite='CRITIQUE'
) TO '/var/www/html/ips.txt';
"
