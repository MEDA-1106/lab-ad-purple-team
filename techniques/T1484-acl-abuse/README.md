# Abus d'ACL — T1484 / T1098

**Statut :** ✅ validée — Attaque · Détection · Chasse · Remédiation · Rejeu (29/12/2026)

Une utilisatrice sans privilège remonte une chaîne de droits mal attribués jusqu'au groupe `DnsAdmins`, qui permet de prendre le contrôle du contrôleur de domaine. Aucun exploit, aucun mot de passe supplémentaire : deux modifications d'appartenance à des groupes, autorisées par l'annuaire lui-même.

La détection native classe ces modifications au niveau 5, au même rang qu'un ajout de routine à un groupe de service. Les règles personnalisées distinguent l'auteur de la modification et la sensibilité du groupe visé.

```
antonella.dorian ──[AddSelf]──► accounting ──[WriteProperty]──► Senior management ──(membre de)──► DnsAdmins
        │                                                                                          │
        └──────────────── bloodyAD : 2 requêtes LDAP de modification ──────────────────────────────┘
                                            │
                         4728 (ajout à un groupe global) · 5136 (attribut member)
                                            │
                  60141 natif, niveau 5 ──► 100106 (auteur non administrateur, niveau 10)
                                                  └──► 100107 (groupe sensible, niveau 14)
```

## Environnement

| Élément | Valeur |
|---|---|
| Point d'entrée | `antonella.dorian`, utilisatrice standard, mot de passe compromis |
| Chaîne exploitée | `AddSelf` sur `accounting`, puis `WriteProperty` de `accounting` sur `Senior management`, membre de `DnsAdmins` |
| Reconnaissance | collecte BloodHound de la [technique précédente](../T1087-bloodhound/) |
| Outillage | Kali Linux `192.168.56.109`, bloodyAD 2.5.7 |
| Journalisation | Security 4728 (Gestion des groupes de sécurité), 5136 (Modification du service d'annuaire) |
| Collecte | Wazuh 4.9.2 `wazuh-lab`, agent `DC01` |

**MITRE ATT&CK :** Privilege Escalation · Domain or Tenant Policy Modification (`T1484`) · Persistence · Account Manipulation (`T1098`)

---

## 1. Attaque

### 1.1 Identification de la chaîne

Les ACL collectées par BloodHound sont filtrées pour ne garder que les droits de modification accordés à des comptes non administrateurs :

![Droits dangereux extraits de la collecte BloodHound](assets/00-recon-acl-bloodhound.png)

Vérification de la destination sur le contrôleur de domaine : `Senior management` est membre de `DnsAdmins`. Les membres de ce groupe administrent le service DNS du DC et peuvent lui faire charger une bibliothèque arbitraire, exécutée avec les droits SYSTEM. Microsoft le classe parmi les groupes à protéger au même titre que les administrateurs.

État initial : `antonella.dorian` n'appartient à aucun des deux groupes.

![État initial des groupes](assets/00-etat-initial-groupes.png)

### 1.2 Escalade

```bash
bloodyad -H 192.168.56.110 -d lab.local -u antonella.dorian -p '…' add groupMember accounting antonella.dorian
bloodyad -H 192.168.56.110 -d lab.local -u antonella.dorian -p '…' add groupMember 'Senior management' antonella.dorian
```

![Escalade en deux requêtes](assets/01-attaque-escalade-acl.png)

La seconde modification n'est possible que parce que la première a réussi : c'est l'appartenance à `accounting` qui ouvre le droit d'écriture sur `Senior management`.

```powershell
Get-ADGroupMember DnsAdmins -Recursive | ? SamAccountName -eq 'antonella.dorian'
```

![antonella.dorian membre de DnsAdmins](assets/02-gain-dnsadmins.png)

L'exploitation du service DNS n'est pas réalisée : le périmètre de la technique est l'obtention du privilège.

---

## 2. Détection

### 2.1 Couverture native

![Alertes natives](assets/03-wazuh-alertes-natives.png)

| Règle | Niveau | Limite |
|---|---|---|
| `60141` « Security Enabled Global Group Member Added » | 5 | identique pour un ajout légitime par l'équipe d'administration et pour une escalade |
| 5136 (modification d'objet) | 0 | aucune alerte |

### 2.2 Signature

![Détail du 4728](assets/04-event-4728-detail.png)

| Champ | Valeur | Lecture |
|---|---|---|
| `subjectUserName` | `antonella.dorian` | l'auteur de la modification n'administre pas les identités |
| `subjectUserSid` / `memberSid` | identiques (`…-1136`) | l'utilisatrice s'ajoute elle-même : abus du droit `AddSelf` |
| `targetUserName` | `Senior management` | groupe imbriqué dans `DnsAdmins` |

Wazuh ne compare pas deux champs d'un même événement. La détection s'appuie donc sur deux listes de référence (listes CDB), maintenues sur le manager :

| Liste | Contenu |
|---|---|
| `ad-admins` | comptes habilités à modifier les groupes (`Administrateur`) |
| `ad-groupes-sensibles` | groupes privilégiés intégrés, `DnsAdmins`, et groupes qui y sont imbriqués (`Senior management`) |

Copies dans [`../../detections/lists/`](../../detections/lists/), déclarées dans `ossec.conf` (section `<ruleset>`).

### 2.3 Règles

```xml
<rule id="100106" level="10">
  <if_sid>60141</if_sid>
  <list field="win.eventdata.subjectUserName" lookup="not_match_key">etc/lists/ad-admins</list>
  <description>Abus d'ACL : $(win.eventdata.subjectUserName) modifie le groupe $(win.eventdata.targetUserName) sans etre administrateur [T1484]</description>
  <mitre><id>T1484</id><id>T1098</id></mitre>
</rule>

<rule id="100107" level="14">
  <if_sid>100106</if_sid>
  <list field="win.eventdata.targetUserName" lookup="match_key">etc/lists/ad-groupes-sensibles</list>
  <description>Escalade de privileges : $(win.eventdata.subjectUserName) entre dans le groupe sensible $(win.eventdata.targetUserName) [T1484]</description>
  <mitre><id>T1484</id><id>T1098</id></mitre>
</rule>
```

- **100106** isole les modifications d'appartenance faites hors de l'équipe d'administration.
- **100107** élève au niveau 14 celles qui touchent un groupe sensible, directement ou par imbrication.
- Les retraits effectués par `Administrateur` lors de la remise à zéro du scénario n'ont déclenché aucune des deux règles.

### 2.4 Démonstration

Deux alertes pour les deux requêtes : `100106` (niveau 10) sur `accounting`, `100107` (niveau 14) sur `Senior management`, classées Account Manipulation et Domain Policy Modification.

[![Abus d'ACL — escalade puis alertes Wazuh](assets/demo-acl-abuse-detection.gif)](assets/demo-acl-abuse-detection.mp4)

### 2.5 Faux positifs

| Source possible | Fréquence attendue | Traitement |
|---|---|---|
| Délégation légitime : service d'assistance gérant les appartenances de certains groupes | quotidienne | inscription des comptes délégués dans `ad-admins`, ou liste dédiée par périmètre |
| Outil de gestion des identités (IAM, synchronisation RH) | régulière, compte de service | ajout du compte de service à `ad-admins` |
| Groupe imbriqué non inscrit dans `ad-groupes-sensibles` | dépend de la maintenance de la liste | export automatisé des membres récursifs des groupes protégés (voir Limites) |

---

## 3. Chasse

### 3.1 Modifications de groupes hors administration

```
data.win.system.eventID:(4728 or 4732 or 4756) and not data.win.eventdata.subjectUserName:Administrateur
```

![Modifications de groupes par des comptes non administrateurs](assets/05-chasse-modifications-groupes.png)

Sur sept jours, seule `antonella.dorian` a modifié des groupes sans y être habilitée.

### 3.2 Chemins d'accès aux groupes sensibles

L'attaquant n'a utilisé qu'un chemin. La chasse recense tous les droits d'écriture accordés à des comptes non administrateurs sur les groupes sensibles et sur les groupes qui y sont imbriqués :

```powershell
$sensibles = 'DnsAdmins','Admins du domaine','Administrateurs','Opérateurs de compte','Opérateurs de sauvegarde','Opérateurs de serveur'
# groupes sensibles + groupes imbriqués, puis lecture de leurs ACL
(Get-Acl "AD:\$dn").Access | ? { $_.ActiveDirectoryRights -match 'GenericAll|GenericWrite|WriteProperty|Self|WriteDacl|WriteOwner' -and $_.IdentityReference -notmatch '<comptes d''administration>' }
```

![Chemins vers les groupes sensibles](assets/06-chasse-chemins-groupes-sensibles.png)

Les entrées des groupes intégrés correspondent aux droits par défaut de Windows. `Senior management`, en revanche, est exposé à trois chemins :

| Principal | Droit | Exposition |
|---|---|---|
| `accounting` | WriteProperty, WriteDacl | chemin exploité |
| `sales` | GenericAll | tout membre de `sales` peut rejoindre `DnsAdmins` |
| `liuka.celestia` | WriteDacl | peut s'attribuer n'importe quel droit sur le groupe |

`DnsAdmins` comptait en outre un membre direct, `marget.joelynn`, dont le compte est exposé à un `WriteOwner` depuis `Office Admin`, lui-même contrôlé par `Senior management`.

---

## 4. Remédiation

```powershell
# Droits d'écriture injustifiés sur Senior management, AddSelf d'antonella.dorian sur accounting
$nettoyage = @{ 'Senior management' = 'LAB\\(accounting|sales|liuka\.celestia)$'; 'accounting' = 'LAB\\antonella\.dorian$' }
foreach ($g in $nettoyage.Keys) {
  $dn = (Get-ADGroup $g).DistinguishedName; $acl = Get-Acl "AD:\$dn"
  $acl.Access | ? { -not $_.IsInherited -and $_.IdentityReference -match $nettoyage[$g] } | %{ [void]$acl.RemoveAccessRule($_) }
  Set-Acl "AD:\$dn" $acl
}
# Imbrications injustifiées dans DnsAdmins
Remove-ADGroupMember DnsAdmins 'Senior management' -Confirm:$false
Remove-ADGroupMember DnsAdmins marget.joelynn -Confirm:$false
# Compte compromis
Remove-ADGroupMember 'Senior management' antonella.dorian -Confirm:$false
Remove-ADGroupMember accounting antonella.dorian -Confirm:$false
Disable-ADAccount antonella.dorian
```

![ACL nettoyées, DnsAdmins vidé, compte désactivé](assets/07-remediation-acl-nettoyees.png)

| | Avant | Après |
|---|---|---|
| Droits d'écriture sur `Senior management` | `accounting`, `sales`, `liuka.celestia` | administrateurs uniquement |
| `AddSelf` sur `accounting` | `antonella.dorian` | supprimé |
| Membres de `DnsAdmins` | `Senior management` (imbriqué), `marget.joelynn` | aucun |
| `antonella.dorian` | active, membre de `DnsAdmins` par héritage | désactivée, hors des groupes |

La remédiation porte sur la cause : les trois chemins vers le groupe sensible et l'imbrication qui lui donnait sa valeur, et pas uniquement sur le chemin emprunté.

**En production :**
- revue périodique des ACL des objets à privilèges (BloodHound, PingCastle) et des groupes imbriqués dans les groupes protégés ;
- délégation des droits d'administration par des groupes dédiés et documentés, jamais à des comptes nominatifs ;
- `DnsAdmins` vide par défaut, administration DNS par le groupe Admins du domaine.

---

## 5. Rejeu

Pour isoler l'effet des ACL, le compte est réactivé le temps du test, avec le mot de passe utilisé lors de l'attaque.

```bash
bloodyad -H 192.168.56.110 -d lab.local -u antonella.dorian -p '…' add groupMember accounting antonella.dorian
bloodyad -H 192.168.56.110 -d lab.local -u antonella.dorian -p '…' add groupMember 'Senior management' antonella.dorian
```

![Modifications refusées](assets/08-rejeu-acces-refuse.png)

L'authentification réussit, les deux modifications sont refusées (`ERROR_DS_INSUFF_ACCESS_RIGHTS`). Le compte est ensuite désactivé à nouveau.

✅ **Preuve d'efficacité** : avec des identifiants valides, l'escalade n'est plus possible.

---

## Incidents et résolution

| Symptôme | Cause | Résolution |
|---|---|---|
| Installation de bloodyAD interrompue, paquets système non configurés | miroir Kali renvoyant `403 Forbidden` pendant une mise à jour de `libc6` et de Python | miroir fixé dans `sources.list`, `dpkg --configure -a`, `apt -f install` |
| `ModuleNotFoundError: bloodyAD` | copie installée par pip pour l'ancienne version de Python, prioritaire dans le `PATH` | suppression de `~/.local/bin/bloodyad`, utilisation de `/usr/bin/bloodyad` |
| Listes CDB absentes après le collage des commandes | invite de mot de passe `sudo` au milieu du collage | `sudo -v` en premier, commandes par blocs |
| Requête de chasse sur `rule.id:60141` incomplète | une fois les règles en place, les modifications hors administration portent l'identifiant `100106` ou `100107` | recherche sur l'identifiant d'événement plutôt que sur la règle |

## Limites

- **Listes à maintenir** : `ad-groupes-sensibles` doit suivre les imbrications. Un groupe ajouté plus tard dans `DnsAdmins` échappe à `100107` tant qu'il n'est pas inscrit. Une tâche planifiée qui exporte les membres récursifs des groupes protégés vers la liste supprimerait cette dépendance.
- **Modifications d'ACL** : un `WriteDacl` exploité modifie le descripteur de sécurité (5136 sur `nTSecurityDescriptor`) avant toute modification d'appartenance. Cette étape n'est pas couverte.
- **Groupes locaux et universels** : la règle est rattachée à `60141` (groupes globaux). Les 4732 et 4756 relèvent d'autres règles natives à couvrir de la même manière.
- **Chasse sur les comptes** : le script recense les droits sur les groupes, pas sur les comptes membres des groupes sensibles ; le cas de `marget.joelynn` a été identifié par recoupement avec la collecte BloodHound.
