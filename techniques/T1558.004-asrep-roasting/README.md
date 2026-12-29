# AS-REP Roasting — T1558.004

**Statut :** ✅ validée — Attaque · Détection · Chasse · Remédiation · Rejeu (13/12/2026)

Un compte dont la pré-authentification Kerberos est désactivée livre, à quiconque le demande et sans aucun identifiant, une réponse chiffrée avec la clé dérivée de son mot de passe. Cette réponse se casse hors ligne, sans contact supplémentaire avec le domaine.

L'attaque laisse une signature nette dans l'événement 4768, mais aucune règle Wazuh native ne le traite : sans règle personnalisée, elle n'apparaît pas dans le SIEM.

```
Kali : impacket-GetNPUsers lab.local/ -usersfile users.txt -no-pass
   → AS-REQ sans pré-authentification pour kathie.gisele
   → DC01 renvoie un AS-REP chiffré en RC4 · 4768 (preAuthType 0, ticketEncryptionType 0x17)
   → agent Wazuh → manager (60000 → 60001 → 60103 → 100100) → dashboard
```

## Environnement

| Élément | Valeur |
|---|---|
| Compte ciblé | `kathie.gisele`, option « Ne pas demander la préauthentification Kerberos » activée par Vulnerable-AD |
| Point d'entrée | aucun identifiant |
| Outillage | Kali Linux `192.168.56.109`, Impacket 0.14.0 |
| Journalisation | Security 4768 (Service d'authentification Kerberos) |
| Collecte | Wazuh 4.9.2 `wazuh-lab`, agent `DC01` |

**MITRE ATT&CK :** Credential Access · Steal or Forge Kerberos Tickets: AS-REP Roasting (`T1558.004`)

---

## 1. Attaque

```bash
echo "kathie.gisele" > users.txt
impacket-GetNPUsers lab.local/ -usersfile users.txt -no-pass -dc-ip 192.168.56.110 -format hashcat
```

![Hash AS-REP récupéré](assets/01-attaque-getnpusers-hash.png)

Le hash `$krb5asrep$23$kathie.gisele@LAB.LOCAL:…` est prêt pour un cassage hors ligne (`hashcat -m 18200`). Le type `23` désigne RC4, le chiffrement le plus rapide à attaquer.

---

## 2. Détection

### 2.1 Couverture native

| Événement | Règle native | Niveau |
|---|---|---|
| 4768 — demande de TGT | aucune, arrêt sur le groupe `60103` | 0 : décodé, non indexé |

L'événement atteint le manager mais n'est jamais promu en alerte : l'attaque est invisible dans le dashboard.

### 2.2 Signature

| Champ | Authentification normale | AS-REP Roasting |
|---|---|---|
| Type de pré-authentification | `2` (horodatage chiffré) | **`0`** (aucune) |
| Type de chiffrement du ticket | `0x12` (AES256) | **`0x17`** (RC4) |
| Adresse du client | `::1` (le DC lui-même) | `::ffff:192.168.56.109` |

| Attaque (`kathie.gisele`) | Référence (`Administrateur`) |
|---|---|
| ![4768 de l'attaque](assets/04-event-4768-attaque.png) | ![4768 normal](assets/05-event-4768-normal.png) |

### 2.3 Règle

```xml
<rule id="100100" level="12">
  <if_sid>60103</if_sid>
  <field name="win.system.eventID">^4768$</field>
  <field name="win.eventdata.preAuthType">^0$</field>
  <field name="win.eventdata.ticketEncryptionType">^0x17$</field>
  <description>AS-REP Roasting detecte : TGT RC4 sans pre-auth pour $(win.eventdata.targetUserName) [T1558.004]</description>
  <mitre><id>T1558.004</id></mitre>
</rule>
```

![Règle 100100](assets/03-regle-custom-local-rules.png)

- `preAuthType 0` caractérise la faiblesse ; `0x17` le choix de l'attaquant. La conjonction des deux écarte les authentifications ordinaires.
- **Rattachement à `60103`.** L'arbre de règles Wazuh n'évalue que les enfants de la première règle correspondante. Rattachée à `60000` puis à `60001`, la règle était chargée sans erreur mais jamais évaluée : le 4768 descend jusqu'à `60103`.

```
60000  événement eventchannel
 └── 60001  canal Security
      └── 60103  groupe Security
           ├── 60106  4624, 4769 … « Windows Logon Success »
           └── 100100 4768 + preAuthType 0 + RC4
```

### 2.4 Validation et démonstration

Alertes de niveau 12, classées AS-REP Roasting dans la vue MITRE.

![Alerte 100100](assets/02-alerte-wazuh-rule100100.png)

[![AS-REP Roasting — attaque puis alerte Wazuh](assets/demo-asrep-roasting-detection.gif)](assets/demo-asrep-roasting-detection.mp4)

### 2.5 Faux positifs

| Source possible | Fréquence attendue | Traitement |
|---|---|---|
| Application ancienne nécessitant la désactivation de la pré-authentification (certains clients Unix, équipements anciens) | rare, comptes identifiés | inventorier ces comptes ; la règle reste pertinente, car le compte reste exposé |
| Client Kerberos limité à RC4 | marginal depuis Windows Server 2008 | aucun : la combinaison `preAuthType 0` + RC4 reste anormale |

Aucune alerte parasite pendant toute la durée du lab.

---

## 3. Chasse

### 3.1 Comptes exposés

```powershell
Get-ADUser -Filter 'DoesNotRequirePreAuth -eq $true' -Properties DoesNotRequirePreAuth |
  Select-Object SamAccountName, Enabled
```

![Comptes sans pré-authentification](assets/06-chasse-comptes-sans-preauth.png)

Un compte exposé : `kathie.gisele`, actif.

### 3.2 Exploitation passée

```powershell
Get-WinEvent -FilterHashtable @{LogName='Security';Id=4768} |
  ?{ $_.Properties[8].Value -eq '0' } |
  select @{n='Compte';e={$_.Properties[0].Value}}, @{n='IP';e={$_.Properties[9].Value}}, @{n='Chiffrement';e={$_.Properties[7].Value}} |
  group Compte,IP,Chiffrement | select Count,Name
```

![Historique des 4768 sans pré-authentification](assets/07-chasse-historique-4768.png)

Quatorze demandes de TGT pour `kathie.gisele`, toutes depuis `192.168.56.109`, en RC4 (`23` en décimal). Le compte est à considérer comme compromis.

---

## 4. Remédiation

```powershell
Set-ADAccountControl -Identity kathie.gisele -DoesNotRequirePreAuth $false
```

![Pré-authentification rétablie](assets/08-remediation-preauth.png)

| | Avant | Après |
|---|---|---|
| `DONT_REQ_PREAUTH` | actif sur `kathie.gisele` | aucun compte concerné |
| Demande de TGT sans identifiant | AS-REP chiffré renvoyé | refusée |

Avec la pré-authentification, le client prouve la connaissance du mot de passe en chiffrant un horodatage avant toute réponse du DC : plus aucune donnée chiffrée par la clé du compte n'est livrée à un tiers.

**En production :**
- changement du mot de passe de `kathie.gisele`, dont quatorze hashs ont été extraits ;
- exécution périodique de la requête 3.1 pour détecter toute réapparition de l'option.

---

## 5. Rejeu

```bash
impacket-GetNPUsers lab.local/ -usersfile users.txt -no-pass -dc-ip 192.168.56.110 -format hashcat
```

![Rejeu sans hash](assets/09-rejeu-echec.png)

`User kathie.gisele doesn't have UF_DONT_REQUIRE_PREAUTH set` ; aucune alerte `100100` sur la fenêtre du rejeu.

![Aucune alerte au rejeu](assets/10-rejeu-aucune-alerte.png)

✅ **Preuve d'efficacité** : la même requête ne livre plus aucun hash.

---

## Incidents et résolution

| Symptôme | Cause | Résolution |
|---|---|---|
| Hash récupéré, aucun 4768 dans Wazuh | sous-catégorie d'audit Kerberos désactivée entre l'installation et le test | réactivation par `auditpol`, vérification avec `auditpol /get` |
| `data.win.system.eventID:4768` sans résultat | événement de niveau 0, non indexé | règle personnalisée |
| Règle chargée, jamais déclenchée | rattachée à `60000` puis `60001` | rattachement à `60103` |
| `wazuh-logtest` ne reproduit pas l'événement | un JSON collé est décodé par `json`, pas par `windows_eventchannel` | validation en conditions réelles |
| Aucune alerte juste après le redémarrage | une règle ne s'applique pas rétroactivement | rejeu de l'attaque après redémarrage du manager |

## Limites

- **Persistance de l'audit** : un réglage `auditpol` local peut être écrasé ; sur un DC de production, la stratégie d'audit avancée est déployée par GPO.
- **Variante AES** : un AS-REP demandé en AES (`0x12`) échappe à la règle. Une seconde règle, de niveau inférieur, sur `preAuthType 0` seul couvrirait ce cas.
- **Détection préventive** : la requête 3.1 pourrait être exécutée périodiquement par Wazuh (commande ou tâche planifiée) pour alerter dès qu'un compte retrouve l'option.
