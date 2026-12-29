# Password spraying — T1110.003

**Statut :** ✅ validée — Attaque · Détection · Chasse · Remédiation · Rejeu (23/12/2026)

Au lieu d'essayer beaucoup de mots de passe sur un seul compte, ce qui le verrouillerait, l'attaquant essaie **un seul mot de passe courant sur tous les comptes** du domaine. Il suffit qu'un utilisateur sur cent ait choisi « saison + année + ! » pour obtenir un accès.

Wazuh voit bien les échecs nativement, mais sa règle de fréquence ne distingue pas un spraying d'un utilisateur qui se trompe dix fois, et ne signale pas les connexions **réussies** au milieu des échecs.

```
Kali : nxc smb 192.168.56.110 -u users.txt -p 'Hiver2026!' --continue-on-success
   → 104 authentifications NTLM, une par compte
   → 102 échecs : Event 4625 (logonType 3, subStatus 0xc000006a = mauvais mot de passe)
   → 2 succès  : Event 4624 (aviva.eleen, marys.kiel)
   → agent Wazuh → manager : 60122 par échec → 10 comptes différents, même IP, < 2 min → règle 100103
```

## Environnement

| Élément | Valeur |
|---|---|
| Cibles | les 104 comptes utilisateur du domaine |
| Comptes faibles | `aviva.eleen`, `marys.kiel` : mot de passe `Hiver2026!` (scénario : mot de passe de saison choisi par l'utilisateur) |
| Point de départ | `j.dupont`, compte standard déjà compromis, pour lister les utilisateurs |
| Attaquant | Kali Linux `192.168.56.109`, NetExec, Impacket v0.14.0 |
| Journal source | Security, Events **4625** (échec) et **4624** (succès) |
| Wazuh | manager 4.9.2 `wazuh-lab` (`192.168.56.11`), agent `DC01` (ID 001) |

**MITRE ATT&CK :** Credential Access · Brute Force: Password Spraying (`T1110.003`)

---

## 0. Reconnaissance

### 0.1 La politique de mots de passe

```powershell
Get-ADDefaultDomainPasswordPolicy | Select-Object LockoutThreshold, LockoutDuration, MinPasswordLength
```

![Politique de verrouillage d'origine](assets/00-politique-verrouillage.png)

- `LockoutThreshold 0` : un compte n'est **jamais** verrouillé, quel que soit le nombre d'échecs.
- `MinPasswordLength 4` : les mots de passe très courts sont acceptés.

Un attaquant peut lire cette politique avec n'importe quel compte du domaine, et adapter le rythme de son attaque pour rester sous le seuil.

### 0.2 La liste des comptes

Tout utilisateur du domaine peut lire l'annuaire :

```bash
impacket-GetADUsers -all lab.local/j.dupont:'Bienvenue2024!' -dc-ip 192.168.56.110 | awk 'f{print $1} /^----/{f=1}' > domain_users.txt
grep -vE '^(krbtgt|Invité)$' domain_users.txt > users.txt; echo j.dupont >> users.txt
```

104 comptes, sans `krbtgt` ni `Invité` (désactivés).

---

## 1. Attaque

```bash
nxc smb 192.168.56.110 -u users.txt -p 'Hiver2026!' --continue-on-success | grep -E '\[\+\]'
```

![Deux comptes compromis](assets/01-attaque-spraying-2-comptes.png)

**2 comptes compromis sur 104**, avec un seul essai par compte. Aucun compte n'a été verrouillé.

---

## 2. Détection

### 2.1 Couverture native

![Alertes natives après l'attaque](assets/02-wazuh-alertes-natives.png)

**102 échecs d'authentification** : exactement les comptes dont le mot de passe n'était pas `Hiver2026!`. Deux règles natives réagissent :

![Règles natives déclenchées](assets/03-regles-natives-declenchees.png)

| Règle | Niveau | Rôle |
|---|---|---|
| `60122` « Logon Failure – Unknown user or bad password » | 5 | une alerte par échec, 102 au total |
| `60204` « Multiple Windows Logon Failures » | 10 | règle de fréquence, une douzaine d'alertes pendant l'attaque |

La `60204` compte des échecs, sans regarder sur **combien de comptes différents** ils portent. Elle réagit de la même façon à un utilisateur qui se trompe dix fois sur son propre compte, et elle noie le dashboard sous une douzaine d'alertes identiques. Surtout, rien ne relie l'attaque aux deux connexions réussies.

### 2.2 Signature

![Détail d'un 4625](assets/04-event-4625-detail.png)

| Champ | Valeur | Signification |
|---|---|---|
| `eventID` | 4625 | échec d'ouverture de session |
| `logonType` | 3 | connexion réseau (SMB) |
| `logonProcessName` | `NtLmSsp` | authentification NTLM |
| `subStatus` | `0xc000006a` | le compte existe, mauvais mot de passe |
| `ipAddress` | `192.168.56.109` | toujours la même machine |
| `targetUserName` | change à chaque event | **un compte différent à chaque fois** |

### 2.3 Règle

Dans `/var/ossec/etc/rules/local_rules.xml` sur le manager (copie dans [`../../detections/local_rules.xml`](../../detections/local_rules.xml)) :

```xml
<rule id="100103" level="12" frequency="10" timeframe="120" ignore="60">
  <if_matched_sid>60122</if_matched_sid>
  <same_field>win.eventdata.ipAddress</same_field>
  <different_field>win.eventdata.targetUserName</different_field>
  <description>Password spraying detecte : echecs sur 10 comptes differents depuis $(win.eventdata.ipAddress) [T1110.003]</description>
  <mitre>
    <id>T1110.003</id>
  </mitre>
</rule>
```

- `frequency="10" timeframe="120"` → au moins 10 échecs (`60122`) en 2 minutes ;
- `same_field ipAddress` → tous depuis **la même machine** ;
- `different_field targetUserName` → sur des **comptes différents** : c'est ce qui sépare le spraying d'une simple faute de frappe répétée ;
- `ignore="60"` → une seule alerte par minute, au lieu d'une douzaine avec la `60204`.

### 2.4 Validation et démo

Validée au premier essai : **une seule** alerte de niveau 12, classée **Password Spraying** dans la vue MITRE.

[![Password spraying — attaque puis alerte Wazuh](assets/demo-password-spraying-detection.gif)](assets/demo-password-spraying-detection.mp4)

### 2.5 Faux positifs

| Source possible | Fréquence attendue | Traitement |
|---|---|---|
| Passerelle partagée (VPN, proxy, serveur de terminaux, NAT) : échecs de nombreux utilisateurs depuis une même adresse | dépend de l'architecture | liste d'exclusion des adresses de passerelle, ou seuil relevé pour ces sources |
| Application mal configurée testant plusieurs comptes de service | ponctuelle | correction de l'application |
| Changement de mot de passe massif (rentrée, politique imposée) | pic ponctuel | alerte assumée, vérifiée par la chasse |

Aucune alerte parasite pendant le lab : une seule source réseau.

---

## 3. Chasse

L'alerte dit qu'une attaque a eu lieu. La question suivante : **a-t-elle réussi ?** Dans l'onglet **Events** de Wazuh, toutes les connexions réussies depuis l'IP de l'attaquant :

```
data.win.eventdata.ipAddress:192.168.56.109 and data.win.system.eventID:4624
```

avec la colonne `data.win.eventdata.targetUserName` ajoutée.

![Connexions réussies depuis Kali](assets/05-chasse-connexions-reussies.png)

`aviva.eleen` et `marys.kiel` se sont connectés depuis Kali juste après le pic d'échecs : ce sont les deux comptes compromis. Ces connexions remontent avec la règle native `92652` (« Successful Remote Logon Detected », niveau 6) : prises une par une, elles semblent normales ; c'est la corrélation avec l'alerte 100103 qui les rend suspectes. La ligne `ANONYMOUS LOGON` correspond à la session anonyme que NetExec ouvre pour identifier la machine.

---

## 4. Remédiation

### 4.1 Les comptes compromis

```powershell
'aviva.eleen','marys.kiel' | %{
  Set-ADAccountPassword $_ -Reset -NewPassword (ConvertTo-SecureString (-join ((33..126) | Get-Random -Count 20 | %{[char]$_})) -AsPlainText -Force)
  Set-ADUser $_ -ChangePasswordAtLogon $true
}
```

### 4.2 La politique du domaine

```powershell
Set-ADDefaultDomainPasswordPolicy lab.local -LockoutThreshold 5 -LockoutDuration 00:30:00 -LockoutObservationWindow 00:30:00 -MinPasswordLength 12 -ComplexityEnabled $true
```

![Nouvelle politique](assets/06-remediation-politique.png)

| | Avant | Après |
|---|---|---|
| Seuil de verrouillage | 0 (jamais) | 5 échecs en 30 minutes |
| Durée du verrouillage | — | 30 minutes |
| Longueur minimale | 4 | 12 |
| Complexité | — | activée |

Preuve que la politique protège : `Hiver2026!` (10 caractères) ne peut plus être choisi.

![Mot de passe faible refusé](assets/07-remediation-mdp-faible-refuse.png)

les mots de passe du type `Hiver2026!` ne sont plus acceptés, et un attaquant ne peut plus essayer qu'une poignée de mots de passe par compte toutes les 30 minutes.

**En production :**
- une **liste de mots de passe interdits** (Microsoft Entra Password Protection, ou un filtre sur les saisons, l'année, le nom de l'entreprise), car `Printemps2026!` respecte 12 caractères et la complexité ;
- l'**authentification multifacteur** sur les accès exposés (VPN, messagerie), qui rend inutile un mot de passe deviné ;
- une politique affinée (**Fine-Grained Password Policy**) plus stricte pour les comptes à privilèges.

---

## 5. Rejeu

Même mot de passe sur les deux comptes compromis :

```bash
nxc smb 192.168.56.110 -d lab.local -u aviva.eleen marys.kiel -p 'Hiver2026!'
```

![Plus aucun compte compromis](assets/08-rejeu-aucun-compte.png)

`STATUS_LOGON_FAILURE` pour les deux : le mot de passe qui les ouvrait ne fonctionne plus.

Côté SIEM, le rejeu sur l'ensemble des comptes a de nouveau déclenché la règle 100103 (15:55) : la remédiation fait échouer l'attaque, mais la détection continue de la voir.

![Détection toujours active](assets/09-rejeu-detection-toujours-active.png)

✅ **Preuve d'efficacité** : plus aucun compte compromis avec le mot de passe du spraying, et l'attaque reste détectée.

---

## Incidents et résolution

| Symptôme | Cause | Résolution |
|---|---|---|
| NetExec affiche `NONE` et un domaine vide (`\aviva.eleen`) | identification de la machine ratée au premier essai | ajouter `-d lab.local` |
| Lors de la vidéo, un seul compte trouvé au lieu de deux | ligne de `marys.kiel` manquée à l'affichage ; la chasse montre bien sa connexion réussie | vérifier dans les 4624, pas seulement dans la sortie de l'outil |
| Rejeu bloqué plusieurs minutes, puis plus aucune réponse SMB | DC01 figé (ressources de l'hôte) | redémarrer DC01, attendre que l'agent soit « Active » |
| Alertes du rejeu reçues avec plusieurs minutes de retard | l'agent renvoie ses events en attente après le redémarrage | élargir la période dans Threat Hunting |

## Limites

- **Spraying lent** : un attaquant patient qui teste un compte toutes les 15 secondes passe sous la règle (10 comptes en 2 minutes). Allonger la fenêtre attrape les attaques lentes, au prix de plus de faux positifs.
- **Verrouillage détourné** : avec un seuil de 5, un attaquant qui essaie 5 mauvais mots de passe sur tous les comptes bloque tout le domaine pendant 30 minutes. Le verrouillage protège les mots de passe, mais ouvre un risque de déni de service ; il doit être réglé avec soin et surveillé (Event **4740**).
- **Succès après le spraying** : la chasse les trouve à la main. Une règle de corrélation (une connexion réussie depuis une IP qui vient de déclencher 100103) les signalerait automatiquement.
- **Kerberos** : le spraying peut aussi passer par Kerberos (outil `kerbrute`), qui produit des Events **4771** et non des 4625 : la règle 100103 ne le voit pas.
- **Sessions anonymes** : NetExec indique `Null Auth:True` sur DC01. Le DC accepte des sessions anonymes, qui permettent de récupérer des informations sans aucun compte ; à désactiver en production.
