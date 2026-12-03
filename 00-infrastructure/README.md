# Infrastructure — montage du lab

Comment j'ai construit le terrain de jeu : un **contrôleur de domaine Windows rendu vulnérable**, instrumenté et relié à un **SIEM Wazuh dédié**. Trois temps : monter le DC → le rendre vulnérable → brancher la détection.

> Détail des techniques d'attaque dans [`../techniques/`](../techniques/).

---


Objectif : construire **mon propre contrôleur de domaine Windows** qui servira de cible, plutôt que d'utiliser un lab clé-en-main (GOAD trop lourd pour 16 Go). Monter et mal configurer l'AD moi-même montre plus de maîtrise et me permet de savoir exactement quoi corriger ensuite.

## VM

- **Windows Server 2022 Standard (Évaluation, expérience de bureau)** sous VirtualBox
- 4 Go RAM · 2 vCPU · disque 50 Go
- 2 cartes réseau : **NAT** (accès internet) + **host-only `vboxnet0`** (réseau du lab)

## Réseau

Carte host-only en **IP statique**, DNS pointant sur elle-même (prérequis d'un DC) :

```powershell
Set-NetIPInterface -InterfaceAlias "Ethernet 2" -Dhcp Disabled
New-NetIPAddress -InterfaceAlias "Ethernet 2" -IPAddress 192.168.56.110 -PrefixLength 24
Set-DnsClientServerAddress -InterfaceAlias "Ethernet 2" -ServerAddresses 127.0.0.1
Rename-Computer -NewName "DC01" -Restart
```

## Promotion en contrôleur de domaine

Installation du rôle AD DS puis création de la forêt `lab.local` :

```powershell
Install-WindowsFeature AD-Domain-Services -IncludeManagementTools

Install-ADDSForest `
  -DomainName "lab.local" `
  -DomainNetbiosName "LAB" `
  -ForestMode "WinThreshold" `
  -DomainMode "WinThreshold" `
  -InstallDns:$true `
  -SafeModeAdministratorPassword (ConvertTo-SecureString "***" -AsPlainText -Force) `
  -Force:$true
```

![Promotion du DC réussie](assets/01-dc-promotion-success.png)

## Vérification

```powershell
Get-ADDomain | Select-Object DNSRoot, NetBIOSName, DomainMode, InfrastructureMaster
```

Le domaine répond : `DNSRoot = lab.local`, `NetBIOSName = LAB`, master = `DC01.lab.local`.

![Get-ADDomain](assets/02-get-addomain-lab-local.png)

> ✅ **Snapshot « AD sain »** pris ici, avant toute injection de vulnérabilité — base de la méthode attaque → remédiation → rejeu.

---

## Mise en vulnérabilité de l'AD

L'annuaire est rendu volontairement vulnérable via le script **[Vulnerable-AD](https://github.com/safebuffer/vulnerable-AD)** (safebuffer / WazeHell), exécuté **sur le DC**. Comme j'introduis moi-même les failles, je sais exactement quoi corriger à l'étape remédiation, et le rejeu prouve que c'est réglé.

## Exécution

Le script définit une fonction `Invoke-VulnAD` qu'il faut appeler avec le domaine (il ne se lance pas tout seul) :

```powershell
Invoke-WebRequest -Uri "https://raw.githubusercontent.com/wazehell/vulnerable-AD/master/vulnad.ps1" -OutFile "C:\vulnad.ps1" -UseBasicParsing
. C:\vulnad.ps1
Invoke-VulnAD -DomainName "lab.local"
```

![Vulnerable-AD en action](assets/03-vulnerable-ad-run.png)

## Ce qui est injecté

| Faille | Cible dans le lab | Technique associée |
|---|---|---|
| Comptes **AS-REP roastables** (pré-auth désactivée) | `kathie.gisele` | AS-REP Roasting (T1558.004) |
| Droits **DCSync** | `shalna.karoly`, `bobbette.dion`, `liuka.celestia` | DCSync (T1003.006) |
| **ACL dangereuses**, abus **DnsAdmins** | divers | Abus d'ACL (T1484) |
| **Mots de passe par défaut** + dans les descriptions | divers | Password spraying / recon |
| **SMB signing désactivé**, politique MDP cassée | domaine | Pass-the-Hash / spraying |

~100 utilisateurs/groupes aléatoires sont créés pour simuler un vrai annuaire.

![103 utilisateurs créés](assets/04-vulnerable-ad-103-users.png)

## Vérifications

**Cible AS-REP** (`DoesNotRequirePreAuth`) :

![Cible AS-REP kathie.gisele](assets/05-asrep-target-kathie-gisele.png)

**Comptes avec droits de réplication (DCSync)** :

![Comptes DCSync](assets/06-dcsync-replication-accounts.png)

## Ajout d'une cible kerberoast réaliste

Le Kerberoasting du script n'ayant pas posé de SPN, j'ai créé **moi-même** un compte de service réaliste (le genre de cible qu'on trouve en vrai) : un SPN + un mot de passe crackable = kerberoastable.

```powershell
New-ADUser -Name "svc_mssql" -SamAccountName "svc_mssql" -UserPrincipalName "svc_mssql@lab.local" `
  -AccountPassword (ConvertTo-SecureString "***" -AsPlainText -Force) `
  -Enabled $true -PasswordNeverExpires $true `
  -ServicePrincipalNames "MSSQL/dc01.lab.local:1433"
```

![Cible kerberoast svc_mssql](assets/07-kerberoast-target-svc-mssql.png)

> ✅ **Snapshot « AD vulnérable »** pris ici — base de départ de toutes les attaques.

---

## Mise en place de la détection

C'est ce qui rend le projet **purple team** et pas seulement offensif : chaque attaque doit être **tracée et remontée** dans un SIEM. Pile de détection = **Sysmon + audit Windows avancé** sur le DC → **agent Wazuh** → **SIEM Wazuh dédié**.

## 1. Sysmon (config SwiftOnSecurity)

Télémétrie fine (création de process, connexions, accès LSASS…) que l'audit Windows seul ne donne pas.

```powershell
Invoke-WebRequest -Uri "https://download.sysinternals.com/files/Sysmon.zip" -OutFile "C:\Tools\Sysmon.zip" -UseBasicParsing
Expand-Archive "C:\Tools\Sysmon.zip" -DestinationPath "C:\Tools\Sysmon" -Force
Invoke-WebRequest -Uri "https://raw.githubusercontent.com/SwiftOnSecurity/sysmon-config/master/sysmonconfig-export.xml" -OutFile "C:\Tools\Sysmon\sysmonconfig.xml" -UseBasicParsing
C:\Tools\Sysmon\Sysmon64.exe -accepteula -i C:\Tools\Sysmon\sysmonconfig.xml
```

![Sysmon installé](assets/08-sysmon-installed.png)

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

![Audit avancé activé](assets/09-audit-policy-set.png)
![Vérification de l'audit](assets/10-audit-policy-verification.png)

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

![Agent DC01 Active](assets/11-wazuh-agent-dc01-active.png)

> ⏳ **À finaliser** : validation bout-en-bout (un event d'attaque qui déclenche une alerte Wazuh). Démontrée avec la première technique (AS-REP Roasting).
