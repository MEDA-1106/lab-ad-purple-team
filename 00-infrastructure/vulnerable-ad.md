# Mise en vulnérabilité de l'AD

L'annuaire est rendu volontairement vulnérable via le script **[Vulnerable-AD](https://github.com/safebuffer/vulnerable-AD)** (safebuffer / WazeHell), exécuté **sur le DC**. Comme j'introduis moi-même les failles, je sais exactement quoi corriger à l'étape remédiation, et le rejeu prouve que c'est réglé.

## Exécution

Le script définit une fonction `Invoke-VulnAD` qu'il faut appeler avec le domaine (il ne se lance pas tout seul) :

```powershell
Invoke-WebRequest -Uri "https://raw.githubusercontent.com/wazehell/vulnerable-AD/master/vulnad.ps1" -OutFile "C:\vulnad.ps1" -UseBasicParsing
. C:\vulnad.ps1
Invoke-VulnAD -DomainName "lab.local"
```

![Vulnerable-AD en action](03-vulnerable-ad-run.png)

## Ce qui est injecté

| Faille | Cible dans le lab | Technique associée |
|---|---|---|
| Comptes **AS-REP roastables** (pré-auth désactivée) | `kathie.gisele` | AS-REP Roasting (T1558.004) |
| Droits **DCSync** | `shalna.karoly`, `bobbette.dion`, `liuka.celestia` | DCSync (T1003.006) |
| **ACL dangereuses**, abus **DnsAdmins** | divers | Abus d'ACL (T1484) |
| **Mots de passe par défaut** + dans les descriptions | divers | Password spraying / recon |
| **SMB signing désactivé**, politique MDP cassée | domaine | Pass-the-Hash / spraying |

~100 utilisateurs/groupes aléatoires sont créés pour simuler un vrai annuaire.

![103 utilisateurs créés](04-vulnerable-ad-103-users.png)

## Vérifications

**Cible AS-REP** (`DoesNotRequirePreAuth`) :

![Cible AS-REP kathie.gisele](05-asrep-target-kathie-gisele.png)

**Comptes avec droits de réplication (DCSync)** :

![Comptes DCSync](06-dcsync-replication-accounts.png)

## Ajout d'une cible kerberoast réaliste

Le Kerberoasting du script n'ayant pas posé de SPN, j'ai créé **moi-même** un compte de service réaliste (le genre de cible qu'on trouve en vrai) : un SPN + un mot de passe crackable = kerberoastable.

```powershell
New-ADUser -Name "svc_mssql" -SamAccountName "svc_mssql" -UserPrincipalName "svc_mssql@lab.local" `
  -AccountPassword (ConvertTo-SecureString "***" -AsPlainText -Force) `
  -Enabled $true -PasswordNeverExpires $true `
  -ServicePrincipalNames "MSSQL/dc01.lab.local:1433"
```

![Cible kerberoast svc_mssql](07-kerberoast-target-svc-mssql.png)

> ✅ **Snapshot « AD vulnérable »** pris ici — base de départ de toutes les attaques.
