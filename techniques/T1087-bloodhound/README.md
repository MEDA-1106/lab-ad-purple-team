# Énumération BloodHound — T1087.002 / T1069.002

**Statut :** ✅ validée — Attaque · Détection · Chasse · Remédiation · Rejeu (23/12/2026)

Avec un simple compte utilisateur, l'attaquant aspire tout l'annuaire : utilisateurs, groupes, appartenances, GPO, ACL. BloodHound en tire ensuite une carte des chemins qui mènent aux droits d'administrateur du domaine.

la collecte ne fait que des **lectures LDAP**, ce que tout utilisateur a le droit de faire. Par défaut, Windows n'en journalise **aucune** et Wazuh ne voit rien. Il a fallu activer un journal de diagnostic du DC, le faire lire par l'agent, puis contourner la hiérarchie des règles natives.

```
Kali : bloodhound-python -d lab.local -u j.dupont -p … -c All
   → authentification NTLM (Kali ne résout pas dc01.lab.local pour Kerberos)
   → des centaines de requêtes LDAP : tous les utilisateurs, groupes, GPO, ACL, puis un SID par membre de groupe
   → DC01 journalise chaque requête : Event 1644 (journal « Directory Service »)
   → agent Wazuh → manager (60000 → 60009 → 100104 par requête → 20 en 1 min → règle 100105) → dashboard
```

## Environnement

| Élément | Valeur |
|---|---|
| Point de départ | `j.dupont`, compte standard compromis (mot de passe `Bienvenue2024!`) |
| Attaquant | Kali Linux `192.168.56.109`, `bloodhound-python` 1.9.0 (BloodHound legacy 4.2/4.3) |
| Journal source | **Directory Service**, Event **1644** (requête LDAP), à activer |
| Wazuh | manager 4.9.2 `wazuh-lab` (`192.168.56.11`), agent `DC01` (ID 001) |

**MITRE ATT&CK :** Discovery · Account Discovery: Domain Account (`T1087.002`) · Permission Groups Discovery: Domain Groups (`T1069.002`)

---

## 0. Rendre l'attaque visible

### 0.1 Journaliser les requêtes LDAP sur le DC

Le DC n'écrit l'Event 1644 que pour les requêtes qui dépassent certains seuils (coûteuses, inefficaces, lentes). Dans le lab, ils sont abaissés à 1 : toutes les requêtes sont journalisées.

```powershell
$k='HKLM:\SYSTEM\CurrentControlSet\Services\NTDS'
Set-ItemProperty "$k\Diagnostics" -Name '15 Field Engineering' -Value 5
New-ItemProperty "$k\Parameters" -Name 'Expensive Search Results Threshold' -Value 1 -PropertyType DWord -Force
New-ItemProperty "$k\Parameters" -Name 'Inefficient Search Results Threshold' -Value 1 -PropertyType DWord -Force
New-ItemProperty "$k\Parameters" -Name 'Search Time Threshold (msecs)' -Value 1 -PropertyType DWord -Force
```

### 0.2 Faire lire le journal par l'agent Wazuh

L'agent ne lit par défaut que Security, System et Application. Ajout dans `C:\Program Files (x86)\ossec-agent\ossec.conf` :

```xml
<ossec_config>
  <localfile>
    <location>Directory Service</location>
    <log_format>eventchannel</log_format>
  </localfile>
</ossec_config>
```

puis `Restart-Service WazuhSvc`.

---

## 1. Attaque

```bash
bloodhound-python -d lab.local -u j.dupont -p 'Bienvenue2024!' -ns 192.168.56.110 -c All --zip
```

![Collecte BloodHound](assets/01-attaque-collecte-bloodhound.png)

**109 utilisateurs, 60 groupes, 2 GPO, 1 ordinateur** et toutes les ACL, en 33 secondes, avec un compte sans aucun privilège. Le `.zip` s'importe dans BloodHound pour afficher les chemins d'attaque. Kali ne résolvant pas `dc01.lab.local`, l'outil s'est authentifié en NTLM au lieu de Kerberos.

---

## 2. Détection

### 2.1 Volume

Une fois les events remontés, le pic est sans ambiguïté : plus de 1 000 requêtes LDAP en quelques secondes.

![Pic de requêtes LDAP dans Wazuh](assets/02-wazuh-pic-requetes-ldap.png)

### 2.2 Distinction avec le trafic légitime

Avec un seuil à 1, le DC journalise aussi ses propres requêtes. Décompte par client sur DC01 :

```powershell
$ev = Get-WinEvent -FilterHashtable @{LogName='Directory Service';Id=1644} -MaxEvents 5000
$ev | %{ if ($_.Message -match 'Client:\s*\r?\n\s*(\S+)') { ($matches[1] -replace ':\d+$','') } } | group | sort Count -desc | select Count, Name
```

```
Count Name
----- ----
  827 SAM                                  ← service interne du DC
   91 192.168.56.109                       ← Kali
   89 [::1]                                ← le DC lui-même
   69 [fe80::75cd:2e10:b3f:b2ab…]          ← le DC lui-même
   25 NTDSAPI                              ← service interne
    5 KCC                                  ← service interne
    3 [fd17:625c:f037:2:e064:ed2d:dd2f:fd6c]
```

et par compte : `UNAVAILABLE` (859), `LAB\DC01$` (185), **`LAB\j.dupont` (91)**.

Une requête de la collecte, telle que Wazuh la reçoit :

```
Client: 192.168.56.109:36469
Starting node: DC=lab,DC=local
Filter: (objectSid=S-1-5-21-3502294115-1147455937-3019703862-498)
Search scope: subtree
Attribute selection: sAMAccountName,distinguishedName,sAMAccountType,name
Visited entries: 1   Returned entries: 1
User: LAB\j.dupont
```

BloodHound résout ici un SID : il répète cette requête pour chaque membre de chaque groupe, d'où le volume.

**La signature :** une **rafale** de requêtes LDAP venues d'une **adresse réseau** (pas du DC lui-même) et faites par un **compte utilisateur** (pas un compte machine en `$`).

### 2.3 Règles

Dans `/var/ossec/etc/rules/local_rules.xml` sur le manager (copie dans [`../../detections/local_rules.xml`](../../detections/local_rules.xml)) :

```xml
<rule id="100104" level="3">
  <if_sid>60009</if_sid>
  <field name="win.system.eventID">^1644$</field>
  <field name="win.system.message" type="pcre2">(?s)Client:\s+\d{1,3}(?:\.\d{1,3}){3}:\d+.*User:\s+\S*[^\s$"]\s*"?$</field>
  <description>Requete LDAP depuis le reseau par un compte utilisateur (1644)</description>
</rule>

<rule id="100105" level="10" frequency="20" timeframe="60" ignore="120">
  <if_matched_sid>100104</if_matched_sid>
  <description>Enumeration AD massive (type BloodHound) : rafale de requetes LDAP depuis le reseau [T1087.002]</description>
  <mitre>
    <id>T1087.002</id>
    <id>T1069.002</id>
  </mitre>
</rule>
```

- **100104** ne garde que les requêtes d'un client **IPv4 du réseau** et d'un compte qui **ne finit pas par `$`** : le bruit interne (`SAM`, `[::1]`, `DC01$`) est écarté.
- Les champs du 1644 ne sont **pas découpés** par Wazuh : tout est dans un seul bloc de texte. La règle lit donc le message complet avec une expression régulière.
- **100105** : au moins 20 de ces requêtes en 1 minute. Une collecte en produit des centaines ; `ignore="120"` limite à une alerte toutes les 2 minutes.

### 2.4 Rattachement à `60009`

Aucune règle native ne vise le journal Directory Service. Pour ces journaux, Wazuh classe les events selon leur gravité :

```
60000  event Windows
 ├── 60001  canal Security …
 ├── 60009  « Windows informational event »   niveau 0  ← capte le 1644 (type Information)
 │    └── 100104                               ← doit être ici
 └── 100104                                    ← accrochée ici au départ : jamais atteinte
```

Première version accrochée à `60000` : aucun résultat. Wazuh descend dans `60009` et n'évalue jamais la règle sœur. Même piège que pour le [Kerberoasting](../T1558.003-kerberoasting/) avec la règle `92651`.

### 2.5 Validation et démo

Alerte **niveau 10**, techniques **Domain Account** et **Domain Groups** dans la vue MITRE.

![Alerte 100105](assets/04-alerte-wazuh-rule100105.png)

[![BloodHound — collecte puis alerte Wazuh](assets/demo-bloodhound-detection.gif)](assets/demo-bloodhound-detection.mp4)

### 2.6 Faux positifs

| Source possible | Fréquence attendue | Traitement |
|---|---|---|
| Serveur applicatif interrogeant l'annuaire en masse (messagerie, GLPI, synchronisation RH) | régulière, source fixe | liste d'exclusion par compte de service (nécessite le décodeur évoqué dans les Limites pour un filtrage par source) |
| Outil d'audit légitime (PingCastle, BloodHound mené par l'équipe sécurité) | planifiée | exclusion temporaire et annoncée |
| Ouverture de session sur un serveur de terminaux (résolution de groupes) | faible volume | sous le seuil de 20 requêtes par minute |

Seuil fixé pour le lab ; à recalibrer sur le volume LDAP réel d'un environnement de production.

---

## 3. Chasse

L'alerte désigne `j.dupont`. Un compte standard qui énumère tout l'annuaire depuis une machine inconnue est presque certainement compromis. Tout ce qu'il a fait depuis cette machine, dans l'onglet **Events** :

```
data.win.eventdata.targetUserName:j.dupont and data.win.eventdata.ipAddress:192.168.56.109
```

![Activité de j.dupont depuis Kali](assets/06-chasse-activite-j-dupont.png)

| Heure | Event | Activité |
|---|---|---|
| 15:24 | 4624 | connexion pour lister les 105 utilisateurs, juste avant le [password spraying](../T1110.003-password-spraying/) |
| 15:27, 15:47 | 4625 | inclus dans le spraying (ce n'était pas son mot de passe) |
| 16:37 → 16:50 | 4624 | connexions des collectes BloodHound |

`j.dupont` est la porte d'entrée de l'attaquant depuis le début (il servait déjà au [Kerberoasting](../T1558.003-kerberoasting/) du 13/12).

---

## 4. Remédiation

On ne peut pas empêcher un utilisateur authentifié de lire l'annuaire : c'est le fonctionnement normal d'AD. La remédiation consiste à **couper l'accès de l'attaquant**.

### 4.1 Premier essai : changer le mot de passe

```powershell
Set-ADAccountPassword j.dupont -Reset -NewPassword (ConvertTo-SecureString '…' -AsPlainText -Force)
```

![Mot de passe changé à 16:56](assets/07-remediation-mdp-change.png)

**Le rejeu a échoué** : avec l'ancien mot de passe, la collecte a de nouveau fonctionné à 16:59.

![Collecte réussie avec l'ancien mot de passe](assets/08-rejeu-collecte-ancien-mdp.png)

![Connexions réussies après le changement](assets/09-rejeu-connexions-ancien-mdp.png)

Cause : après un changement de mot de passe, Windows **accepte encore l'ancien pendant 60 minutes pour les authentifications NTLM réseau** (paramètre `OldPasswordAllowedPeriod`), pour ne pas casser les sessions et services en cours. Or l'outil s'authentifiait justement en NTLM.

### 4.2 Remédiation corrigée : désactiver le compte

```powershell
Disable-ADAccount j.dupont
New-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' -Name OldPasswordAllowedPeriod -Value 0 -PropertyType DWord -Force
```

![Compte désactivé, période de grâce supprimée](assets/10-remediation-compte-desactive.png)

- La **désactivation** coupe l'accès immédiatement, quel que soit le protocole : c'est le bon réflexe en réponse à incident.
- `OldPasswordAllowedPeriod = 0` supprime la période de grâce de l'ancien mot de passe sur le DC.

**En production :**
- une réduction des chemins d'attaque que BloodHound révèle (ACL trop larges, appartenances de groupes inutiles) : c'est l'objet de la technique [Abus d'ACL](../T1484-acl-abuse/) ;
- le **modèle en tiers** (tiering) : les comptes d'administration ne se connectent jamais aux postes ordinaires, ce qui vide les chemins de BloodHound ;
- des **comptes leurres** (honeytokens) : un compte d'administration fictif que seule une énumération peut découvrir ; toute tentative de l'utiliser est une alerte certaine.

---

## 5. Rejeu

```bash
bloodhound-python -d lab.local -u j.dupont -p 'Bienvenue2024!' -ns 192.168.56.110 -c All --zip
```

![Collecte impossible](assets/11-rejeu-collecte-impossible.png)

`Failure to authenticate with LDAP … data 52e` : identifiants refusés, la collecte s'arrête avant la moindre requête.

Côté SIEM : une alerte pour la collecte de la vidéo (16:50), une pour la collecte faite avec l'ancien mot de passe (17:00), plus rien après la désactivation (17:02). La détection a vu l'attaque même quand la première remédiation n'avait pas suffi.

![Alertes 100105 pendant le rejeu](assets/12-rejeu-alertes-100105.png)

✅ **Preuve d'efficacité** : le compte compromis ne permet plus aucune collecte.

---

## Incidents et résolution

| Symptôme | Cause | Résolution |
|---|---|---|
| Aucune trace de la collecte dans Wazuh | Windows ne journalise pas les lectures LDAP ; l'agent ne lit pas le journal Directory Service | seuils du 1644 à 1, `localfile` « Directory Service » dans l'agent |
| Règle d'observation 100104 jamais déclenchée | la règle native `60009` (niveau 0) capte les events « Information » des journaux sans règle dédiée | `<if_sid>60009</if_sid>` |
| Recherche `data.win.eventdata.data:*192.168.56.109*` sans résultat | le champ est trop long pour être indexé en entier ; la recherche par phrase sur `message` ne fonctionne pas non plus | décompte côté DC, puis règle sur le message complet (les règles le lisent, la recherche non) |
| Plus de 1 000 alertes 100104 d'un coup | l'agent renvoie en bloc les events accumulés à sa reconnexion | vérifier dans quelques messages que le client est bien Kali |
| Collecte réussie après le changement de mot de passe | période de grâce NTLM de 60 minutes (`OldPasswordAllowedPeriod`) | désactiver le compte, période de grâce à 0 |
| Collecte passée de 33 s à 2 min 21 s | la journalisation de toutes les requêtes LDAP ralentit le DC | acceptable en lab, jamais en production |

## Limites

- **Seuils du 1644** : journaliser toutes les requêtes LDAP n'est pas tenable en production. Des seuils réalistes sont à conserver (requêtes coûteuses, plus de 1 000 objets parcourus), qui captent les grosses requêtes de BloodHound mais pas les résolutions de SID une par une.
- **IPv6** : la règle 100104 ne reconnaît qu'un client **IPv4**. Une collecte faite en IPv6 lui échapperait ; il faudrait étendre l'expression régulière.
- **Pas de regroupement par source** : l'IP du client n'est pas un champ décodé, donc la règle 100105 compte toutes les requêtes réseau ensemble et ne peut pas dire « 20 requêtes **de la même machine** ». Un décodeur personnalisé qui extrait `Client` et `User` du message le permettrait.
- **Collecte lente** : l'option `--throttle` de SharpHound, ou une collecte limitée (`-c DCOnly`, `-c Group`), passe sous le seuil de 20 requêtes par minute.
- **Autres canaux** : une partie de l'énumération passe par SAMR et SMB (sessions, administrateurs locaux) et ne produit pas de 1644 ; la restriction des appels SAM à distance (`RestrictRemoteSAM`) la limite.
