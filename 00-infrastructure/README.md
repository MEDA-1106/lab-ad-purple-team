# Infrastructure

Construction du terrain d'essai : un contrôleur de domaine Windows Server 2022 volontairement affaibli, instrumenté, et relié à un SIEM Wazuh dédié. La mise en place suit trois phases, chacune clôturée par un instantané VirtualBox qui sert de point de retour.

| Phase | Résultat | Instantané |
|---|---|---|
| 1. Contrôleur de domaine | forêt `lab.local` opérationnelle | « AD sain » |
| 2. Mise en vulnérabilité | ~100 comptes, faiblesses injectées | « AD vulnérable » |
| 3. Instrumentation | événements d'attaque collectés dans Wazuh | — |

Le script [`setup-lab.ps1`](setup-lab.ps1) rejoue les phases 2 et 3 côté contrôleur de domaine.

---

## Phase 1 — Contrôleur de domaine

### Machine virtuelle

| Paramètre | Valeur |
|---|---|
| Système | Windows Server 2022 Standard (évaluation, expérience de bureau) |
| Ressources | 4 Go de RAM · 2 vCPU · 50 Go |
| Réseau | NAT (mises à jour) + host-only `vboxnet0` (réseau du lab) |

Le choix d'un domaine construit sur mesure plutôt que d'un lab prêt à l'emploi (GOAD) répond à deux contraintes : tenir dans 16 Go de RAM, et connaître précisément chaque faiblesse introduite, condition d'une remédiation vérifiable.

### Adressage

La carte host-only reçoit une adresse fixe ; le DNS pointe sur la machine elle-même, prérequis d'un contrôleur de domaine.

```powershell
Set-NetIPInterface -InterfaceAlias "Ethernet 2" -Dhcp Disabled
New-NetIPAddress -InterfaceAlias "Ethernet 2" -IPAddress 192.168.56.110 -PrefixLength 24
Set-DnsClientServerAddress -InterfaceAlias "Ethernet 2" -ServerAddresses 127.0.0.1
Rename-Computer -NewName "DC01" -Restart
```

### Promotion

```powershell
Install-WindowsFeature AD-Domain-Services -IncludeManagementTools

Install-ADDSForest `
  -DomainName "lab.local" -DomainNetbiosName "LAB" `
  -ForestMode "WinThreshold" -DomainMode "WinThreshold" `
  -InstallDns:$true `
  -SafeModeAdministratorPassword (ConvertTo-SecureString "***" -AsPlainText -Force) `
  -Force:$true
```

![Promotion du contrôleur de domaine](assets/01-dc-promotion-success.png)

```powershell
Get-ADDomain | Select-Object DNSRoot, NetBIOSName, DomainMode, InfrastructureMaster
```

![Domaine lab.local](assets/02-get-addomain-lab-local.png)

Instantané **« AD sain »** pris à ce stade, avant toute injection de faiblesse.

---

## Phase 2 — Mise en vulnérabilité

### Vulnerable-AD

Le script [Vulnerable-AD](https://github.com/safebuffer/vulnerable-AD) peuple l'annuaire et y introduit des configurations dangereuses. Il est récupéré sur un **commit figé**, pour que le lab reste reproductible quelle que soit l'évolution du dépôt :

```powershell
$commit = 'fba130ecd416cbb8bad8b7da5a97717d45504025'   # dernier commit, 20/10/2022
Invoke-WebRequest "https://raw.githubusercontent.com/safebuffer/vulnerable-AD/$commit/vulnad.ps1" -OutFile C:\Tools\vulnad.ps1 -UseBasicParsing
. C:\Tools\vulnad.ps1
Invoke-VulnAD -DomainName "lab.local"
```

![Exécution de Vulnerable-AD](assets/03-vulnerable-ad-run.png)

![Annuaire peuplé](assets/04-vulnerable-ad-103-users.png)

Le contenu de l'annuaire est tiré au hasard à chaque exécution : noms de comptes, appartenances et ACL diffèrent d'une installation à l'autre. Les noms cités dans la documentation sont ceux de ce lab.

### Faiblesses exploitées

| Faiblesse | Objet dans ce lab | Technique |
|---|---|---|
| Pré-authentification Kerberos désactivée | `kathie.gisele` | [AS-REP Roasting](../techniques/T1558.004-asrep-roasting/) |
| Compte de service à SPN, mot de passe faible | `svc_mssql` (ajouté, voir ci-dessous) | [Kerberoasting](../techniques/T1558.003-kerberoasting/) |
| Droits de réplication | `shalna.karoly`, `bobbette.dion`, `liuka.celestia` | [DCSync](../techniques/T1003.006-dcsync/) |
| Mots de passe faibles, aucun verrouillage | domaine | [Password spraying](../techniques/T1110.003-password-spraying/) |
| Lecture de l'annuaire par tout utilisateur | domaine (comportement par défaut) | [Énumération BloodHound](../techniques/T1087-bloodhound/) |
| ACL permissives, imbrication dans `DnsAdmins` | `accounting`, `Senior management` | [Abus d'ACL](../techniques/T1484-acl-abuse/) |
| NTLM accepté pour les comptes à privilèges | `Administrateur` | [Pass-the-Hash](../techniques/T1550.002-pass-the-hash/) |

![Cible AS-REP](assets/05-asrep-target-kathie-gisele.png)

![Comptes dotés des droits de réplication](assets/06-dcsync-replication-accounts.png)

### Compte de service kerberoastable

Vulnerable-AD n'ayant posé aucun SPN sur un compte utilisateur, un compte de service représentatif est ajouté : SPN SQL Server, mot de passe saisonnier, sans expiration.

```powershell
New-ADUser -Name "svc_mssql" -SamAccountName "svc_mssql" -UserPrincipalName "svc_mssql@lab.local" `
  -AccountPassword (ConvertTo-SecureString "***" -AsPlainText -Force) `
  -Enabled $true -PasswordNeverExpires $true `
  -ServicePrincipalNames "MSSQL/dc01.lab.local:1433"
```

![Compte svc_mssql](assets/07-kerberoast-target-svc-mssql.png)

Instantané **« AD vulnérable »** pris à ce stade : point de départ de toutes les techniques.

---

## Phase 3 — Instrumentation

Chaîne de collecte : audit Windows avancé et Sysmon sur le contrôleur de domaine, agent Wazuh, SIEM dédié.

### Sysmon

Télémétrie système absente de l'audit Windows : création de processus avec ligne de commande et parent, connexions réseau, accès à LSASS. Configuration SwiftOnSecurity, également figée sur un commit :

```powershell
$commit = '1836897f12fbd6a0a473665ef6abc34a6b497e31'   # dernier commit, 16/10/2021
Invoke-WebRequest "https://download.sysinternals.com/files/Sysmon.zip" -OutFile C:\Tools\Sysmon.zip -UseBasicParsing
Expand-Archive C:\Tools\Sysmon.zip -DestinationPath C:\Tools\Sysmon -Force
Invoke-WebRequest "https://raw.githubusercontent.com/SwiftOnSecurity/sysmon-config/$commit/sysmonconfig-export.xml" -OutFile C:\Tools\Sysmon\sysmonconfig.xml -UseBasicParsing
C:\Tools\Sysmon\Sysmon64.exe -accepteula -i C:\Tools\Sysmon\sysmonconfig.xml
```

![Sysmon installé](assets/08-sysmon-installed.png)

Le binaire Sysmon, lui, est distribué par Microsoft sans version figée ; la version installée se relève avec `Sysmon64.exe -?`.

### Audit avancé

Sur un système en français, les sous-catégories sont ciblées par GUID : leurs noms localisés provoquent l'erreur `0x57`.

| Sous-catégorie | GUID | Événements | Technique |
|---|---|---|---|
| Service d'authentification Kerberos | `0CCE9242` | 4768 | AS-REP Roasting |
| Opérations de ticket du service Kerberos | `0CCE9240` | 4769 | Kerberoasting |
| Validation des informations d'identification | `0CCE923F` | 4776 | Password spraying |
| Ouverture de session | `0CCE9215` | 4624, 4625 | Spraying, Pass-the-Hash |
| Fermeture de session | `0CCE9216` | 4634 | chasse |
| Accès au service d'annuaire | `0CCE923B` | 4662 | DCSync |
| Modification du service d'annuaire | `0CCE923C` | 5136 | Abus d'ACL |
| Gestion des groupes de sécurité | `0CCE9237` | 4728, 4732, 4756 | Abus d'ACL |

```powershell
'0CCE9242','0CCE9240','0CCE923F','0CCE9215','0CCE9216','0CCE923B','0CCE923C','0CCE9237' | %{
  auditpol /set /subcategory:"{$_-69AE-11D9-BED3-505054503030}" /success:enable /failure:enable }
```

![Audit avancé](assets/09-audit-policy-set.png)

![Vérification de l'audit](assets/10-audit-policy-verification.png)

### Journalisation des requêtes LDAP

Les lectures de l'annuaire ne sont pas auditées par défaut. Pour la détection de l'énumération, le contrôleur de domaine journalise les requêtes LDAP (événement 1644, journal « Directory Service ») :

```powershell
$k = 'HKLM:\SYSTEM\CurrentControlSet\Services\NTDS'
Set-ItemProperty "$k\Diagnostics" -Name '15 Field Engineering' -Value 5
'Expensive Search Results Threshold','Inefficient Search Results Threshold','Search Time Threshold (msecs)' | %{
  New-ItemProperty "$k\Parameters" -Name $_ -Value 1 -PropertyType DWord -Force | Out-Null }
```

Les seuils à 1 journalisent toutes les requêtes : adapté au lab, trop coûteux en production (voir [Énumération BloodHound](../techniques/T1087-bloodhound/)).

### SIEM Wazuh

Wazuh 4.9.2 all-in-one (manager, indexer, dashboard) sur Ubuntu Server 22.04, `wazuh-lab` (`192.168.56.11`), distinct de l'environnement [Home SOC](https://github.com/MEDA-1106/home_soc).

```bash
curl -sO https://packages.wazuh.com/4.9/wazuh-install.sh
sudo bash ./wazuh-install.sh -a
# mémoire de l'indexer limitée à 1 Go pour tenir sur l'hôte
sudo sed -i 's/^-Xms.*/-Xms1g/; s/^-Xmx.*/-Xmx1g/' /etc/wazuh-indexer/jvm.options
sudo systemctl restart wazuh-indexer
```

Règles personnalisées : [`../detections/local_rules.xml`](../detections/local_rules.xml) dans `/var/ossec/etc/rules/`. Listes de référence : [`../detections/lists/`](../detections/lists/) dans `/var/ossec/etc/lists/`, déclarées dans `/var/ossec/etc/ossec.conf` :

```xml
<ruleset>
  <list>etc/lists/ad-admins</list>
  <list>etc/lists/ad-groupes-sensibles</list>
</ruleset>
```

### Agent Wazuh

```powershell
msiexec.exe /i wazuh-agent.msi /q WAZUH_MANAGER='192.168.56.11' WAZUH_AGENT_NAME='DC01'
cd 'C:\Program Files (x86)\ossec-agent'
.\agent-auth.exe -m 192.168.56.11 -A DC01    # enrôlement manuel : le MSI n'avait pas créé la clé
NET START WazuhSvc
```

Journaux collectés en plus de Security, System et Application, dans `ossec.conf` de l'agent :

```xml
<localfile>
  <location>Microsoft-Windows-Sysmon/Operational</location>
  <log_format>eventchannel</log_format>
</localfile>
<localfile>
  <location>Directory Service</location>
  <log_format>eventchannel</log_format>
</localfile>
```

![Agent DC01 actif](assets/11-wazuh-agent-dc01-active.png)

### Validation de la chaîne

La remontée de bout en bout est démontrée par chaque technique : l'attaque est lancée depuis Kali, l'événement correspondant est collecté sur DC01 et l'alerte apparaît dans le dashboard. Sept techniques sont validées, avec dix règles personnalisées (100100 à 100109) ; le détail figure dans la [couverture](../README.md#couverture).

Point d'exploitation récurrent : après chaque redémarrage du manager, l'agent reste déconnecté plusieurs minutes et les événements de cet intervalle sont perdus. L'état « Active » de l'agent est vérifié avant chaque attaque.
