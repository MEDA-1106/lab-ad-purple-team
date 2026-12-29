# Pass-the-Hash — T1550.002

**Statut :** ✅ validée — Attaque · Détection · Chasse · Remédiation · Rejeu (29/12/2026)

Le hash NTLM du compte `Administrateur` suffit à s'authentifier sur le contrôleur de domaine et à y exécuter des commandes, sans connaître le mot de passe. En NTLM, le serveur ne vérifie qu'une réponse calculée à partir du hash : celui-ci tient lieu de mot de passe.

Nativement, l'attaque produit une connexion de niveau 6 et une exécution de niveau 3, deux alertes isolées qui ne décrivent pas une prise de contrôle du DC. C'est aussi la première technique du lab dont la détection s'appuie sur Sysmon.

```
Kali : nxc smb 192.168.56.110 -u Administrateur -H <hash NT> -x whoami
   → authentification NTLM réseau          → 4624 type 3, NTLM      → 92652 (6)  → 100108 (10)
   → exécution à distance par WMI (wmiexec)
        WmiPrvSE.exe → cmd.exe /Q /c whoami 1> \Windows\Temp\<aléatoire> 2>&1
                     → whoami.exe          → Sysmon 1               → 92032 (3)  → 100109 (12)
```

## Environnement

| Élément | Valeur |
|---|---|
| Compte ciblé | `Administrateur`, administrateur du domaine |
| Origine du hash | extraction par DCSync avant remédiation (scénario) ; recalculé sur Kali pour ne pas rejouer le DCSync |
| Outillage | Kali Linux `192.168.56.109`, NetExec (méthode d'exécution wmiexec), Impacket |
| Journalisation | Security 4624 ; Sysmon 1 (création de processus, configuration SwiftOnSecurity) |
| Collecte | Wazuh 4.9.2 `wazuh-lab`, agent `DC01` |

**MITRE ATT&CK :** Lateral Movement · Use Alternate Authentication Material: Pass the Hash (`T1550.002`) · Execution · Windows Management Instrumentation (`T1047`)

---

## 1. Attaque

```bash
python3 -c "from impacket.ntlm import compute_nthash; print(compute_nthash('…').hex())"
nxc smb 192.168.56.110 -d lab.local -u Administrateur -H 82b41464745a687ccf6f02347dcbaabf -x whoami
```

![Authentification par hash et exécution sur le DC](assets/01-attaque-pass-the-hash.png)

- `(Pwn3d!)` : le hash ouvre un accès administrateur au contrôleur de domaine.
- `Executed command via wmiexec` puis `lab\administrateur` : exécution de code sur le DC sans connaissance du mot de passe.

---

## 2. Détection

### 2.1 Couverture native

**Authentification** — cinq connexions réussies d'`Administrateur` en NTLM depuis Kali, règle `92652` « Successful Remote Logon Detected », niveau 6 :

![Connexions NTLM du compte Administrateur](assets/02-wazuh-connexion-ntlm.png)

**Exécution** — Sysmon remonte bien dans Wazuh ; l'exécution de `whoami` est classée par `92032` « Suspicious Windows cmd shell execution », niveau 3 :

![Événements Sysmon dans Wazuh](assets/03-wazuh-sysmon-natif.png)

Deux alertes de faible niveau, sans lien entre elles, pour la prise de contrôle du compte le plus privilégié du domaine.

### 2.2 Signatures

**Authentification** : un administrateur du domaine qui s'authentifie en NTLM sur le DC depuis une machine non référencée. Dans un domaine sain, l'administration passe par Kerberos depuis des postes dédiés.

**Exécution** : l'événement Sysmon de `whoami.exe` porte la trace de l'outil dans la ligne de commande de son parent.

![Détail Sysmon de l'exécution](assets/04-event-sysmon-wmiexec.png)

```
image             : C:\Windows\System32\whoami.exe
parentCommandLine : cmd.exe /Q /c whoami 1> \Windows\Temp\tjOXny 2>&1
user              : LAB\Administrateur        integrityLevel : High
```

WMI ne renvoie pas la sortie d'une commande : l'outil la redirige vers un fichier temporaire au nom aléatoire, relu ensuite par SMB (`\Windows\Temp\…` pour NetExec, `\\127.0.0.1\ADMIN$\__…` pour Impacket). Ce motif n'apparaît pas dans l'administration courante.

### 2.3 Règles

```xml
<rule id="100108" level="10">
  <if_sid>92652</if_sid>
  <field name="win.eventdata.authenticationPackageName">^NTLM$</field>
  <list field="win.eventdata.targetUserName" lookup="match_key">etc/lists/ad-admins</list>
  <description>Pass-the-Hash possible : authentification NTLM reseau du compte administrateur $(win.eventdata.targetUserName) depuis $(win.eventdata.ipAddress) [T1550.002]</description>
  <mitre><id>T1550.002</id></mitre>
</rule>

<rule id="100109" level="12">
  <if_sid>61603, 92031, 92032</if_sid>
  <field name="win.eventdata.parentCommandLine" type="pcre2">(?i)cmd\.exe\s+/Q\s+/c\s.+1(?:>|&gt;)\s*\\+(?:Windows\\+Temp\\+\w+|127\.0\.0\.1\\+ADMIN\$\\+\S+)\s+2(?:>|&gt;)&(?:amp;)?1</field>
  <description>Execution a distance type wmiexec : $(win.eventdata.user) lance $(win.eventdata.image) [T1047 / T1550.002]</description>
  <mitre><id>T1047</id><id>T1550.002</id></mitre>
</rule>
```

- **100108** réutilise la liste `ad-admins` créée pour l'[abus d'ACL](../T1484-acl-abuse/) : la même référence sert à deux détections.
- **100109** est rattachée à `61603` (Sysmon 1, niveau 0) et à ses enfants `92031` et `92032`, qui captent les exécutions lancées par `cmd.exe /c` : rattachée au seul parent, la règle ne serait jamais évaluée.
- L'expression accepte `>` et sa forme encodée `&gt;`, telle qu'elle apparaît dans le dashboard.

### 2.4 Démonstration

Une commande `whoami` produit douze alertes : `100108` (niveau 10) pour chaque authentification, `100109` (niveau 12) pour `whoami.exe` et `conhost.exe`, classées Pass the Hash et Windows Management Instrumentation.

[![Pass-the-Hash — exécution puis alertes Wazuh](assets/demo-pass-the-hash-detection.gif)](assets/demo-pass-the-hash-detection.mp4)

### 2.5 Faux positifs

| Source possible | Fréquence attendue | Traitement |
|---|---|---|
| `100108` : application ou équipement ne parlant que NTLM, authentifié avec un compte d'administration | dépend du parc | identifier la source (champ `ipAddress`) et retirer le compte d'administration de cet usage |
| `100108` : accès par adresse IP plutôt que par nom (Kerberos impossible, repli NTLM) | fréquent chez les administrateurs | bonne pratique à corriger ; liste d'exclusion des postes d'administration si nécessaire |
| `100109` : outil d'administration légitime reposant sur Impacket ou un motif `cmd /Q /c … 1> …` | rare | exclusion nominative par compte de service |

---

## 3. Chasse

Sources d'authentification NTLM réseau du compte `Administrateur`, sur sept jours :

```
data.win.eventdata.targetUserName:Administrateur and data.win.eventdata.authenticationPackageName:NTLM and data.win.eventdata.logonType:3
```

![Authentifications NTLM du compte Administrateur](assets/05-chasse-ntlm-administrateur.png)

27 authentifications, toutes depuis `192.168.56.109` : tentatives du [password spraying](../T1110.003-password-spraying/) et contrôle du [DCSync](../T1003.006-dcsync/) le 23/12, Pass-the-Hash le 29/12. Une seule source, non référencée comme poste d'administration, utilise le compte le plus privilégié du domaine : la machine est à isoler et le hash à considérer comme compromis.

---

## 4. Remédiation

Le Pass-the-Hash repose entièrement sur NTLM. Le groupe intégré **Protected Users** interdit NTLM à ses membres, impose Kerberos avec chiffrement AES et supprime la mise en cache de leurs identifiants.

```powershell
Add-ADGroupMember 'Protected Users' Administrateur
```

![Administrateur dans Protected Users](assets/06-remediation-protected-users.png)

| | Avant | Après |
|---|---|---|
| Authentification NTLM du compte | acceptée | refusée (`STATUS_ACCOUNT_RESTRICTION`) |
| Hash NTLM dérobé | équivaut au mot de passe | inutilisable |
| Authentification Kerberos | acceptée | acceptée |

Le mot de passe n'a volontairement pas été modifié avant le rejeu : le hash reste valide, et son refus ne peut venir que de Protected Users.

**En production :**
- rotation du mot de passe des comptes dont le hash a pu être extrait, et double réinitialisation de `krbtgt` si le DCSync est avéré ;
- comptes d'administration nominatifs dans Protected Users, utilisés uniquement depuis des postes d'administration dédiés (modèle en tiers) ;
- **LAPS** pour les comptes administrateurs locaux, afin qu'un hash extrait d'un poste ne serve sur aucun autre ;
- restriction progressive de NTLM à l'échelle du domaine, après audit des usages (journal NTLM Operational).

---

## 5. Rejeu

Même commande, même hash :

```bash
nxc smb 192.168.56.110 -d lab.local -u Administrateur -H 82b41464745a687ccf6f02347dcbaabf -x whoami
```

![Authentification NTLM refusée](assets/07-rejeu-ntlm-refuse.png)

`STATUS_ACCOUNT_RESTRICTION` : le compte refuse NTLM, aucune commande n'est exécutée.

Contre-épreuve en Kerberos avec le mot de passe :

```bash
nxc smb dc01.lab.local -d lab.local -u Administrateur -p '…' -k
```

![Authentification Kerberos acceptée](assets/08-rejeu-kerberos-autorise.png)

L'accès légitime est préservé : seule l'authentification par hash est bloquée.

✅ **Preuve d'efficacité** : un hash valide du compte administrateur ne permet plus aucun accès au contrôleur de domaine.

---

## Limites

- **Comptes hors liste** : `100108` ne couvre que les comptes de `ad-admins`. Un Pass-the-Hash sur un administrateur local ou un compte de service n'est signalé que par `100109`, et seulement si l'exécution passe par wmiexec.
- **Autres méthodes d'exécution** : smbexec (création de service, 7045), atexec (tâche planifiée, 4698) et psexec produisent des traces différentes, non couvertes par `100109`.
- **Overpass-the-Hash** : le hash NTLM peut servir à obtenir un ticket Kerberos (clé RC4). Protected Users bloque ce cas en imposant AES ; un hash AES dérobé, lui, resterait utilisable.
- **Signature d'outil** : `100109` détecte un motif propre à NetExec et Impacket. Un outil qui récupère la sortie autrement y échappe ; la détection de `WmiPrvSE.exe` lançant un interpréteur de commandes serait plus générique, au prix de faux positifs à évaluer.
