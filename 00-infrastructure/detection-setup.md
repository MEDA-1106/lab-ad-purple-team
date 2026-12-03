# Mise en place de la détection

C'est ce qui rend le projet **purple team** et pas seulement offensif : chaque attaque doit être **tracée et remontée** dans un SIEM. Pile de détection = **Sysmon + audit Windows avancé** sur le DC → **agent Wazuh** → **SIEM Wazuh dédié**.

## 1. Sysmon (config SwiftOnSecurity)

Télémétrie fine (création de process, connexions, accès LSASS…) que l'audit Windows seul ne donne pas.

```powershell
Invoke-WebRequest -Uri "https://download.sysinternals.com/files/Sysmon.zip" -OutFile "C:\Tools\Sysmon.zip" -UseBasicParsing
Expand-Archive "C:\Tools\Sysmon.zip" -DestinationPath "C:\Tools\Sysmon" -Force
Invoke-WebRequest -Uri "https://raw.githubusercontent.com/SwiftOnSecurity/sysmon-config/master/sysmonconfig-export.xml" -OutFile "C:\Tools\Sysmon\sysmonconfig.xml" -UseBasicParsing
C:\Tools\Sysmon\Sysmon64.exe -accepteula -i C:\Tools\Sysmon\sysmonconfig.xml
```

![Sysmon installé](08-sysmon-installed.png)

## 2. Politique d'audit Windows avancée

Pour générer les events clés des attaques AD. Windows en **français** → on cible les sous-catégories **par GUID** (les noms localisés donnent l'erreur 0x57) :

```powershell
# Kerberos (auth 4768 + tickets 4769), validation des identifiants
auditpol /set /subcategory:"{0CCE9242-69AE-11D9-BED3-505054503030}" /success:enable /failure:enable
auditpol /set /subcategory:"{0CCE9240-69AE-11D9-BED3-505054503030}" /success:enable /failure:enable
auditpol /set /subcategory:"{0CCE923F-69AE-11D9-BED3-505054503030}" /success:enable /failure:enable
# Ouverture/fermeture de session (4624/4625)
auditpol /set /subcategory:"{0CCE9215-69AE-11D9-BED3-505054503030}" /success:enable /failure:enable
auditpol /set /subcategory:"{0CCE9216-69AE-11D9-BED3-505054503030}" /success:enable /failure:enable
# Accès au service d'annuaire (DCSync 4662) + modifications (ACL 5136)
auditpol /set /subcategory:"{0CCE923B-69AE-11D9-BED3-505054503030}" /success:enable /failure:enable
auditpol /set /subcategory:"{0CCE923C-69AE-11D9-BED3-505054503030}" /success:enable /failure:enable
```

![Audit avancé activé](09-audit-policy-set.png)
![Vérification de l'audit](10-audit-policy-verification.png)

Events ciblés : **4768** (AS-REP), **4769** (Kerberoasting), **4662** (DCSync), **5136** (ACL), **4625** (spraying).

## 3. SIEM Wazuh dédié

Un **Wazuh all-in-one** (manager + indexer + dashboard) sur une VM Ubuntu Server dédiée (`192.168.56.11`), séparé de mon Home SOC pour garder des captures propres.

```bash
curl -sO https://packages.wazuh.com/4.9/wazuh-install.sh
sudo bash ./wazuh-install.sh -a
```

RAM optimisée pour tenir sur l'hôte 16 Go (heap de l'indexer bridé) :
```bash
sudo sed -i 's/^-Xms.*/-Xms1g/; s/^-Xmx.*/-Xmx1g/' /etc/wazuh-indexer/jvm.options
sudo systemctl restart wazuh-indexer
```

## 4. Agent Wazuh sur le DC

Installation + **enrôlement manuel** (l'auto-enrôlement du MSI n'avait pas créé la clé) :

```powershell
msiexec.exe /i wazuh-agent.msi /q WAZUH_MANAGER='192.168.56.11' WAZUH_AGENT_NAME='DC01'
cd 'C:\Program Files (x86)\ossec-agent'
.\agent-auth.exe -m 192.168.56.11 -A DC01
NET START WazuhSvc
```

Ajout de la remontée **Sysmon** dans `ossec.conf` de l'agent :
```xml
<localfile>
  <location>Microsoft-Windows-Sysmon/Operational</location>
  <log_format>eventchannel</log_format>
</localfile>
```

Agent `DC01` **Active** dans le dashboard :

![Agent DC01 Active](11-wazuh-agent-dc01-active.png)

> ⏳ **À finaliser** : validation bout-en-bout (un event d'attaque qui déclenche une alerte Wazuh). Démontrée avec la première technique (AS-REP Roasting).
