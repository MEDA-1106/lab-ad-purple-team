# AS-REP Roasting — T1558.004

**Statut :** 🔄 en cours — Attaque ✅ · Détection ✅ · Chasse ⬜ · Remédiation ⬜ · Rejeu ⬜ (détection validée le 06/12/2026)

Demande d'un TGT Kerberos pour un compte **qui n'exige pas la pré-authentification**, depuis Kali, sans aucun mot de passe. Le contrôleur de domaine répond avec un morceau chiffré par la clé du compte : l'attaquant le casse ensuite hors ligne. Point clé défensif : l'attaque laisse une signature très nette dans l'**Event 4768**, mais **aucune règle Wazuh native ne la remonte**. Il faut une règle custom, et l'accrocher au bon endroit de l'arborescence Wazuh.

```
Kali : impacket-GetNPUsers lab.local/ -usersfile users.txt -no-pass
   → AS-REQ sans pré-auth pour kathie.gisele
   → DC01 répond (AS-REP chiffré en RC4) + Event 4768 (preAuthType 0, ticketEncryptionType 0x17)
   → agent Wazuh (eventchannel Security) → manager (60000 → 60001 → 60103 → règle 100100) → dashboard
```

[![AS-REP Roasting — attaque puis alerte Wazuh](assets/demo-asrep-roasting-detection.gif)](assets/demo-asrep-roasting-detection.mp4)

*Attaque lancée depuis Kali, puis alerte niveau 12 dans Wazuh Threat Hunting. Cliquer sur l'aperçu pour ouvrir la vidéo.*

## Environnement

| Élément | Valeur |
|---|---|
| Cible | DC01 — Windows Server 2022, domaine `lab.local` (LAB), `192.168.56.110` |
| Compte visé | `kathie.gisele` — « Ne pas demander la préauthentification Kerberos » coché par Vulnerable-AD |
| Attaquant | Kali Linux `192.168.56.109`, Impacket v0.14.0 |
| Journal source | Security (`Microsoft-Windows-Security-Auditing`), Event **4768** |
| Wazuh | manager all-in-one 4.9.2 `wazuh-lab` (`192.168.56.11`), agent `DC01` (ID 001) |

**MITRE ATT&CK :** Credential Access · Steal or Forge Kerberos Tickets: AS-REP Roasting (`T1558.004`)

---

## 1. Attaque

Le compte cible est connu (repéré lors de la mise en vulnérabilité). Aucun identifiant n'est nécessaire :

```bash
echo "kathie.gisele" > users.txt
impacket-GetNPUsers lab.local/ -usersfile users.txt -no-pass -dc-ip 192.168.56.110 -format hashcat
```

![Hash AS-REP récupéré depuis Kali](assets/01-attaque-getnpusers-hash.png)

Résultat : un hash `$krb5asrep$23$kathie.gisele@LAB.LOCAL:...`, prêt à être cassé hors ligne (`hashcat -m 18200`). Le `23` indique un chiffrement **RC4**, le plus rapide à casser.

---

## 2. Détection

### 2.1 La signature dans l'Event 4768

Chaque demande de TGT produit un **4768** sur le DC. La différence entre un usage normal et l'attaque tient dans deux champs :

| Champ | Authentification normale | AS-REP Roasting |
|---|---|---|
| `Type de pré-authentification` | `2` (horodatage chiffré) | **`0`** (aucune) |
| `Type de chiffrement du ticket` | `0x12` (AES256) | **`0x17`** (RC4) |
| `Adresse du client` | `::1` (le DC lui-même) | `::ffff:192.168.56.109` (Kali) |

| Attaque (`kathie.gisele`) | Normal (`Administrateur`) |
|---|---|
| ![4768 de l'attaque](assets/04-event-4768-attaque.png) | ![4768 normal](assets/05-event-4768-normal.png) |

Vérification côté DC :

```powershell
Get-WinEvent -FilterHashtable @{LogName='Security';Id=4768} -MaxEvents 30 |
  ?{$_.Message -match "kathie"} | select -First 1 | fl Message
```

### 2.2 Comportement natif de Wazuh

| Événement | Règle native | Niveau |
|---|---|---|
| 4768 — demande de TGT | aucune (s'arrête sur le groupe `60103`) | 0 (décodé, pas d'alerte) |

Le 4768 arrive bien au manager et il est décodé, mais **aucune règle native ne le traite** : il reste au niveau 0, n'est pas écrit dans `alerts.json` et n'apparaît donc pas dans le dashboard. Sans règle custom, l'attaque est invisible dans le SIEM.

### 2.3 Règle custom

Dans `/var/ossec/etc/rules/local_rules.xml` sur le manager (copie dans [`../../detections/local_rules.xml`](../../detections/local_rules.xml)) :

```xml
<group name="windows,ad_attacks,">
  <rule id="100100" level="12">
    <if_sid>60103</if_sid>
    <field name="win.system.eventID">^4768$</field>
    <field name="win.eventdata.preAuthType">^0$</field>
    <field name="win.eventdata.ticketEncryptionType">^0x17$</field>
    <description>AS-REP Roasting detecte : TGT RC4 sans pre-auth pour $(win.eventdata.targetUserName) [T1558.004]</description>
    <mitre>
      <id>T1558.004</id>
    </mitre>
  </rule>
</group>
```

![Règle 100100 dans local_rules.xml](assets/03-regle-custom-local-rules.png)

Les réglages :
- `if_sid 60103` → c'est le point d'accroche décisif (voir §2.4). Le 4769, très proche, est traité par la règle native `60106`, elle aussi enfant de `60103`.
- `preAuthType 0` → le cœur de la faille : le compte accepte une demande sans pré-authentification.
- `ticketEncryptionType 0x17` → l'attaquant force RC4 pour casser plus vite. Les deux conditions ensemble évitent de lever une alerte sur les authentifications normales.
- `level 12` → même niveau que les autres détections d'accès aux identifiants du projet.
- `T1558.004` → l'alerte apparaît sous « AS-REP Roasting » dans la vue MITRE du dashboard.

Validation avant redémarrage :

```bash
sudo /var/ossec/bin/wazuh-analysisd -t
sudo systemctl restart wazuh-manager
```

### 2.4 Pourquoi `60103` et pas `60000`

Les règles Windows de Wazuh forment un arbre. Quand un événement correspond à une règle, Wazuh descend dans ses enfants et **ne revient pas évaluer les règles sœurs** :

```
60000  tout événement eventchannel                    (0575-win-base_rules.xml)
 └── 60001  canal Security
      └── 60103  groupe Security (connexions, comptes) (0580-win-security_rules.xml)
           ├── 60106  4624, 4769 …  « Windows Logon Success »
           └── 100100 4768 + preAuthType 0 + RC4  ← règle custom
```

Accrochée à `60000` puis à `60001`, la règle était chargée sans erreur mais **ne se déclenchait jamais** : le 4768 descendait dans `60001` puis `60103` sans repasser par elle. Placée sous `60103`, à côté de `60106`, elle est évaluée.

### 2.5 Validation

Contrôle direct côté manager, après une attaque rejouée **après** le redémarrage :

```bash
sudo grep '"id":"100100"' /var/ossec/logs/alerts/alerts.json | tail -3
```

```json
"rule": {"level": 12, "id": "100100",
  "description": "AS-REP Roasting detecte : TGT RC4 sans pre-auth pour kathie.gisele [T1558.004]",
  "mitre": {"id": ["T1558.004"], "tactic": ["Credential Access"], "technique": ["AS-REP Roasting"]}}
"agent": {"id": "001", "name": "DC01", "ip": "192.168.56.110"}
```

Dashboard **Threat Hunting**, filtre `rule.id:100100` : alertes **niveau 12** et technique **AS-REP Roasting** dans la vue MITRE.

![Alerte 100100 dans Wazuh](assets/02-alerte-wazuh-rule100100.png)

---

## 3. Chasse

*À venir.*

---

## 4. Remédiation

*À venir.* Mesure prévue : décocher « Ne pas demander la préauthentification Kerberos » sur les comptes concernés.

---

## 5. Rejeu

*À venir.* Objectif : rejouer exactement la même commande et constater qu'aucun hash n'est renvoyé.

---

## Problèmes rencontrés

| Symptôme | Cause | Solution |
|---|---|---|
| Hash récupéré, mais aucun 4768 côté Wazuh | sous-catégorie d'audit « Service d'authentification Kerberos » inactive sur le DC (réglée à l'installation, plus active au moment du test) | `auditpol /set /subcategory:"{0CCE9242-69AE-11D9-BED3-505054503030}" /success:enable /failure:enable`, vérifier avec `auditpol /get` |
| `data.win.system.eventID:4768` → *No results* alors que le DC journalise | aucune règle native ne promeut le 4768 : niveau 0, non indexé | règle custom 100100 |
| Règle chargée sans erreur mais jamais déclenchée | accrochée à `60000`, puis `60001` : le 4768 descend dans `60103` sans repasser par elle | `<if_sid>60103</if_sid>` |
| `wazuh-logtest` ne reproduit pas l'event | un JSON collé est décodé par `json`, pas par `windows_eventchannel` : la chaîne `60000 → 60103` n'est jamais évaluée | tester en conditions réelles (attaque + `alerts.json`) |
| Doute sur l'arrivée de l'event au manager | `alerts.json` ne contient que les alertes | activer temporairement `<logall_json>yes</logall_json>` et chercher dans `archives.json`, puis le désactiver |
| `grep 100100 alerts.log` renvoie des lignes trompeuses | le log de la commande `sudo grep` contient lui-même « 100100 » | chercher `'"id":"100100"'` dans `alerts.json` |
| Aucune alerte juste après le redémarrage | une règle ne s'applique pas rétroactivement | rejouer l'attaque **après** `restart wazuh-manager` |

## Limites et suite

- **Persistance de l'audit** : le réglage `auditpol` local n'a pas tenu dans le temps. Sur un DC, la stratégie d'audit doit être posée par **GPO** (*Configuration avancée de la stratégie d'audit*) pour ne pas être écrasée.
- **Variante AES** : un attaquant peut demander un AS-REP en AES (`0x12`). La règle actuelle exige RC4 ; une seconde règle de niveau inférieur sur `preAuthType 0` seul couvrirait ce cas.
- **Chasse proactive** : lister tous les comptes avec `DONT_REQ_PREAUTH`, sans attendre une attaque (étape 3).
