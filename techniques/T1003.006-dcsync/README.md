# DCSync — T1003.006

**Statut :** ✅ validée — Attaque · Détection · Chasse · Remédiation · Rejeu (23/12/2026)

Un compte qui détient les **droits de réplication** de l'annuaire peut se faire passer pour un contrôleur de domaine et demander au vrai DC de lui « répliquer » les secrets de n'importe quel compte, `krbtgt` compris. Aucun code n'est exécuté sur le DC : l'attaquant utilise le protocole de réplication normal (DRSUAPI). Avec le hash de `krbtgt`, il peut ensuite forger des tickets Kerberos pour n'importe qui (Golden Ticket).

Aucune règle Wazuh native ne traite l'événement 4662 qui la trahit : sans règle personnalisée, l'attaque n'apparaît pas dans le SIEM.

```
Kali : impacket-secretsdump lab.local/liuka.celestia:…@192.168.56.110 -just-dc-user krbtgt
   → authentification sur DC01 (4624 depuis 192.168.56.109)
   → requête DRSUAPI GetNCChanges : « réplique-moi les secrets de krbtgt »
   → DC01 vérifie le droit « Replicating Directory Changes All » → accordé
   → Event 4662 (propriété 1131f6ad…, objet domainDNS) + hash NTLM et clés AES de krbtgt renvoyés
   → agent Wazuh → manager (60000 → 60001 → 60103 → règle 100102) → dashboard
```

## Environnement

| Élément | Valeur |
|---|---|
| Comptes vulnérables | `shalna.karoly`, `bobbette.dion`, `liuka.celestia` : description « Replication Account », droits de réplication sur la racine du domaine |
| Compte utilisé | `liuka.celestia`, mot de passe faible `Replication2025` (scénario : compte de service récupéré par l'attaquant) |
| Cible | `krbtgt`, le compte qui signe tous les tickets Kerberos du domaine |
| Attaquant | Kali Linux `192.168.56.109`, Impacket v0.14.0 |
| Journal source | Security, Event **4662** (sous-catégorie « Accès au service d'annuaire ») |
| Wazuh | manager 4.9.2 `wazuh-lab` (`192.168.56.11`), agent `DC01` (ID 001) |

**MITRE ATT&CK :** Credential Access · OS Credential Dumping: DCSync (`T1003.006`)

---

## 0. Préparation

### 0.1 Audit du service d'annuaire

Le 4662 n'est produit que si l'audit de la sous-catégorie est activé :

```powershell
auditpol /get /subcategory:"{0CCE923B-69AE-11D9-BED3-505054503030}"
```

```
Accès DS            Succès et échec
```

### 0.2 Qui détient les droits de réplication ?

```powershell
Import-Module ActiveDirectory
$guids = '1131f6aa-9c07-11d1-f79f-00c04fc2dcd2','1131f6ad-9c07-11d1-f79f-00c04fc2dcd2','89e95b76-444d-4c62-991a-0facbeda640c'
(Get-Acl "AD:\DC=lab,DC=local").Access |
  ?{ $_.ObjectType.ToString() -in $guids } |
  select IdentityReference, ObjectType | sort IdentityReference
```

| GUID | Droit |
|---|---|
| `1131f6aa-…` | Replicating Directory Changes |
| `1131f6ad-…` | Replicating Directory Changes **All** (donne accès aux secrets) |
| `89e95b76-…` | Replicating Directory Changes In Filtered Set |

En plus des groupes légitimes (contrôleurs de domaine, Administrateurs), trois comptes utilisateur apparaissent : `LAB\shalna.karoly`, `LAB\bobbette.dion`, `LAB\liuka.celestia`.

---

## 1. Attaque

```bash
impacket-secretsdump lab.local/liuka.celestia:'Replication2025'@192.168.56.110 -just-dc-user krbtgt
```

![Hash de krbtgt récupéré](assets/01-attaque-secretsdump-krbtgt.png)

En une commande, l'attaquant obtient le hash NTLM de `krbtgt` (`2a73c376…`) et ses clés AES. Avec eux, il peut forger un **Golden Ticket** : un TGT valide pour n'importe quel utilisateur, y compris un administrateur du domaine, et valable tant que le mot de passe de `krbtgt` ne change pas.

---

## 2. Détection

### 2.1 Signature

```powershell
Get-WinEvent -FilterHashtable @{LogName='Security';Id=4662} -MaxEvents 50 |
  ?{$_.Message -match "liuka.celestia"} | select -First 1 | fl Message
```

```
Un opération a été effectuée sur un objet.

Sujet :
    Nom du compte :         liuka.celestia
    Domaine du compte :     LAB

Objet :
    Serveur de l'objet :    DS
    Type d'objet :          %{19195a5b-6da0-11d0-afd3-00c04fd930c9}      ← domainDNS (la racine du domaine)

Informations sur l'opération :
    Accès :                 Contrôle d'accès
    Masque d'accès :        0x100                                       ← droit étendu (Control Access)
    Propriétés :            {1131f6ad-9c07-11d1-f79f-00c04fc2dcd2}      ← Replicating Directory Changes All
```

| Champ | Réplication légitime | DCSync |
|---|---|---|
| `Nom du compte` | compte machine d'un DC (`DC01$`) | **compte utilisateur** (`liuka.celestia`) |
| `Propriétés` | GUID de réplication | GUID de réplication (`1131f6ad…`) |
| `Type d'objet` | `domainDNS` | `domainDNS` |

Le GUID seul ne suffit pas : les DC répliquent entre eux en permanence. Ce qui trahit l'attaque, c'est **qui** le demande.

### 2.2 Couverture native

Le 4662 de l'attaque n'apparaît nulle part dans les alertes : Wazuh ne fournit aucune règle pour cet event. Il s'arrête à la règle générique `60103` (« audit réussi », niveau 0), sans alerte. La dernière alerte liée à `liuka.celestia` était une simple fermeture de session (`60137`).

### 2.3 Règle

Dans `/var/ossec/etc/rules/local_rules.xml` sur le manager (copie dans [`../../detections/local_rules.xml`](../../detections/local_rules.xml)) :

```xml
<rule id="100102" level="14">
  <if_sid>60103</if_sid>
  <field name="win.system.eventID">^4662$</field>
  <field name="win.eventdata.properties" type="pcre2">(?i)1131f6aa-9c07-11d1-f79f-00c04fc2dcd2|1131f6ad-9c07-11d1-f79f-00c04fc2dcd2|89e95b76-444d-4c62-991a-0facbeda640c</field>
  <field name="win.eventdata.subjectUserName" type="pcre2" negate="yes">\$$</field>
  <description>DCSync detecte : $(win.eventdata.subjectUserName) demande la replication des secrets du domaine [T1003.006]</description>
  <mitre>
    <id>T1003.006</id>
  </mitre>
</rule>
```

- `properties` → l'un des trois GUID de réplication, sans tenir compte de la casse.
- `subjectUserName` en `negate` → exclusion des comptes machine (nom finissant par `$`), donc de la réplication normale entre DC.
- `level 14` → plus haut que les deux techniques précédentes : un DCSync réussi donne les clés de tout le domaine.
- `if_sid 60103` → le 4662 n'a aucune règle native plus profonde ; contrairement au Kerberoasting, un seul parent suffit.

### 2.4 Validation

Dashboard **Threat Hunting**, filtre `rule.id:100102` : alertes **niveau 14**, technique **DCSync** dans la vue MITRE. La règle a fonctionné du premier coup.

![Alertes 100102 dans Wazuh](assets/05-alerte-wazuh-rule100102.png)

### 2.5 Démonstration

[![DCSync — attaque puis alerte Wazuh](assets/demo-dcsync-detection.gif)](assets/demo-dcsync-detection.mp4)

### 2.6 Faux positifs

| Source possible | Fréquence attendue | Traitement |
|---|---|---|
| Azure AD Connect / Entra Connect (synchronisation des hachages de mots de passe) | permanente, compte `MSOL_…` | exclusion nominative du compte de synchronisation, documentée |
| Outils de sauvegarde ou d'audit d'annuaire utilisant DRSUAPI | ponctuelle | exclusion nominative après validation |
| Administrateur lançant une réplication depuis un poste | exceptionnelle | alerte légitime : un administrateur n'a pas de raison de répliquer les secrets |

Le test de contrôle du rejeu, mené avec le compte `Administrateur`, a déclenché la règle : comportement attendu.

---

## 3. Chasse

Une alerte DCSync pose deux questions : depuis quand ce compte réplique-t-il, et d'où ?

### 3.1 Combien de demandes de réplication ?

```powershell
Get-WinEvent -FilterHashtable @{LogName='Security';Id=4662} |
  ?{$_.Message -match '1131f6a[ad]-9c07|89e95b76' -and $_.Properties[1].Value -notmatch '\$$'} |
  select TimeCreated, @{n='Compte';e={$_.Properties[1].Value}} | sort TimeCreated
```

![Demandes de réplication par liuka.celestia](assets/07-chasse-replications.png)

**12 demandes** de réplication par `liuka.celestia`, entre 14:39 et 14:55. Aucun autre compte utilisateur n'a répliqué.

### 3.2 D'où viennent-elles ?

Le 4662 ne contient pas d'adresse IP ; elle se retrouve dans les ouvertures de session (4624) du même compte :

```powershell
Get-WinEvent -FilterHashtable @{LogName='Security';Id=4624} |
  ?{$_.Properties[5].Value -eq 'liuka.celestia'} |
  select TimeCreated, @{n='IP';e={$_.Properties[18].Value}}, @{n='Type';e={$_.Properties[8].Value}}
```

![Connexions de liuka.celestia depuis Kali](assets/08-chasse-origine-ip.png)

**10 connexions**, toutes depuis `192.168.56.109`, une machine qui n'est pas un contrôleur de domaine. La chasse désigne le compte compromis (`liuka.celestia`) et la machine à isoler.

---

## 4. Remédiation

### 4.1 Retirer les droits de réplication

Les trois comptes « Replication Account » n'ont aucune raison de répliquer l'annuaire :

```powershell
$acl = Get-Acl "AD:\DC=lab,DC=local"
$acl.Access | ?{ $_.ObjectType.ToString() -in $guids -and
                 $_.IdentityReference -match 'shalna.karoly|bobbette.dion|liuka.celestia' } |
  %{ [void]$acl.RemoveAccessRule($_) }
Set-Acl "AD:\DC=lab,DC=local" $acl
```

![Droits retirés, seuls les DC et administrateurs restent](assets/09-remediation-droits-retires.png)

Il ne reste plus que les **contrôleurs de domaine** et les **Administrateurs**.

### 4.2 Réinitialiser `krbtgt` deux fois

Retirer les droits n'annule pas le vol : l'attaquant possède déjà le hash de `krbtgt` et peut forger des Golden Tickets. Il faut changer ce mot de passe **deux fois**, car le DC accepte encore les tickets signés avec l'avant-dernier mot de passe :

```powershell
1..2 | %{ Set-ADAccountPassword krbtgt -Reset -NewPassword (ConvertTo-SecureString (-join ((33..126) | Get-Random -Count 32 | %{[char]$_})) -AsPlainText -Force) }
Get-ADUser krbtgt -Properties PasswordLastSet | Select-Object SamAccountName, PasswordLastSet
```

![krbtgt réinitialisé](assets/10-remediation-krbtgt-reinitialise.png)

| | Avant | Après |
|---|---|---|
| Comptes avec droits de réplication | DC, Administrateurs + 3 comptes utilisateur | DC et Administrateurs uniquement |
| Hash `krbtgt` | `2a73c376…`, connu de l'attaquant | nouveau, inconnu |
| Golden Ticket forgé avec le hash volé | valide | refusé |

**En production :**
- un **délai d'au moins 10 heures** (durée de vie d'un TGT) entre les deux réinitialisations de `krbtgt`, pour ne pas casser les sessions en cours ; dans le lab, elles ont été faites à la suite ;
- la **désactivation ou le changement du mot de passe** des trois comptes, et l'isolement de la machine `192.168.56.109` identifiée par la chasse ;
- un **audit régulier des ACL** de la racine du domaine (BloodHound, PingCastle), car ces droits sont souvent accordés pour un outil puis oubliés.

---

## 5. Rejeu

### 5.1 Même attaque, même compte

```bash
impacket-secretsdump lab.local/liuka.celestia:'Replication2025'@192.168.56.110 -just-dc-user krbtgt
```

![Réplication refusée](assets/11-rejeu-acces-refuse.png)

Plus aucun hash : le DC répond `ERROR_DS_DRA_BAD_DN`. Le message est trompeur : il ne s'agit pas d'un problème de nom d'objet, mais du code que renvoie le DC quand un compte sans droit de réplication demande les secrets d'un compte précis.

### 5.2 Test de contrôle

Pour prouver que l'échec vient bien de la remédiation et pas de la commande, la même commande avec un compte qui a légitimement ces droits, l'Administrateur :

```bash
impacket-secretsdump lab.local/Administrateur:'…'@192.168.56.110 -just-dc-user krbtgt
```

![Contrôle : nouveau hash krbtgt](assets/12-controle-admin-nouveau-hash.png)

- La commande fonctionne : la syntaxe et l'objet visé sont corrects, seul le droit manque à `liuka.celestia`.
- Le hash de `krbtgt` est maintenant `8f8a7d8a…`, différent du hash volé (`2a73c376…`) : ce que l'attaquant a récupéré ne sert plus à rien.

### 5.3 Côté SIEM

Aucune nouvelle alerte `100102` après la remédiation : le compteur reste à 9, les alertes de l'attaque et de la vidéo.

![Aucune nouvelle alerte](assets/13-rejeu-aucune-alerte.png)

✅ **Preuve d'efficacité** : le compte compromis ne peut plus répliquer l'annuaire, et le hash `krbtgt` volé est périmé.

---

## Incidents et résolution

| Symptôme | Cause | Résolution |
|---|---|---|
| `Get-Acl : Lecteur introuvable … « AD »` | le lecteur `AD:` n'existe qu'une fois le module chargé | `Import-Module ActiveDirectory` avant `Get-Acl` |
| Filtre sur les GUID sans résultat | `ObjectType` est un objet `Guid`, pas une chaîne | comparer `$_.ObjectType.ToString()` |
| secretsdump : `The NETBIOS connection with the remote host timed out` | DC ralenti par le manque de ressources de l'hôte (enregistrement vidéo en cours) | arrêter l'enregistrement, vérifier le `ping`, relancer |
| Copier-coller impossible entre l'hôte et les VM | presse-papiers de l'hôte bloqué | désactiver puis réactiver le presse-papiers partagé de VirtualBox |

## Limites

- **Comptes administrateurs** : la règle 100102 signale aussi une réplication faite par un administrateur depuis un poste. C'est voulu (un administrateur n'a normalement aucune raison de le faire), mais un outil de sauvegarde ou de synchronisation légitime (Azure AD Connect par exemple) produirait des alertes à exclure par nom de compte.
- **Pas d'IP dans le 4662** : l'origine se retrouve par corrélation avec les 4624. Une règle plus fine croiserait l'adresse source avec la liste des DC ; c'est ce que font les sondes réseau (trafic DRSUAPI venant d'une machine qui n'est pas un DC).
- **Golden Ticket non démontré** : le scénario s'arrête au vol du hash. Son utilisation (forge du ticket, puis 4769 sans 4768 préalable) serait un prolongement naturel.
