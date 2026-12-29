# Kerberoasting — T1558.003

**Statut :** ✅ validée — Attaque · Détection · Chasse · Remédiation · Rejeu (13/12/2026)

Tout utilisateur du domaine peut demander un ticket de service pour un compte doté d'un SPN : c'est le fonctionnement normal de Kerberos. Ce ticket est chiffré avec la clé dérivée du mot de passe du compte de service, et se casse hors ligne.

L'événement 4769 de l'attaque est intercepté par une règle native de niveau 0 : une règle personnalisée rattachée au mauvais parent n'est jamais évaluée.

```
Kali : impacket-GetUserSPNs lab.local/j.dupont:… -request
   → requête LDAP des comptes à SPN → svc_mssql
   → TGS-REQ pour MSSQL/dc01.lab.local:1433
   → DC01 délivre un ticket RC4 · 4769 (ticketEncryptionType 0x17)
   → agent Wazuh → manager (60103 → 60106 → 92651 → 100101) → dashboard
```

## Environnement

| Élément | Valeur |
|---|---|
| Compte ciblé | `svc_mssql`, SPN `MSSQL/dc01.lab.local:1433`, mot de passe saisonnier |
| Point d'entrée | `j.dupont`, utilisateur standard dont le mot de passe a été dérobé |
| Outillage | Kali Linux `192.168.56.109`, Impacket 0.14.0, John the Ripper |
| Journalisation | Security 4769 (Opérations de ticket du service Kerberos) |
| Collecte | Wazuh 4.9.2 `wazuh-lab`, agent `DC01` |

**MITRE ATT&CK :** Credential Access · Steal or Forge Kerberos Tickets: Kerberoasting (`T1558.003`)

---

## 1. Attaque

### 1.1 Obtention du ticket

```bash
impacket-GetUserSPNs lab.local/j.dupont:'…' -dc-ip 192.168.56.110 -request -outputfile kerberoast.txt
```

![Ticket de service récupéré](assets/01-attaque-getuserspns-hash.png)

Le préfixe `$krb5tgs$23$` indique un ticket chiffré en RC4.

### 1.2 Cassage hors ligne

Les mots de passe d'entreprise suivent souvent le motif saison, année, caractère spécial : 112 candidats suffisent.

```bash
for s in Spring Summer Autumn Winter Printemps Ete Automne Hiver; do for y in 2020 2021 2022 2023 2024 2025 2026; do echo "${s}${y}"; echo "${s}${y}"'!'; done; done > saisons.txt
john --format=krb5tgs --wordlist=saisons.txt kerberoast.txt
```

![Mot de passe retrouvé](assets/02-hash-casse.png)

Mot de passe retrouvé en moins d'une seconde. Cette étape se déroule entièrement sur la machine de l'attaquant : le DC n'en voit rien.

---

## 2. Détection

### 2.1 Signature

![4769 de l'attaque](assets/04-event-4769-attaque.png)

| Champ | Usage normal | Kerberoasting |
|---|---|---|
| Nom du service | compte machine (`DC01$`) ou `krbtgt` | **compte utilisateur** à SPN (`svc_mssql`) |
| Type de chiffrement du ticket | `0x12` (AES256) | **`0x17`** (RC4) |
| Adresse du client | `::1` | `::ffff:192.168.56.109` |

### 2.2 Règle

```xml
<rule id="100101" level="12">
  <if_sid>60106, 92651</if_sid>
  <field name="win.system.eventID">^4769$</field>
  <field name="win.eventdata.ticketEncryptionType">^0x17$</field>
  <field name="win.eventdata.serviceName" type="pcre2" negate="yes">\$$|^krbtgt$</field>
  <description>Kerberoasting detecte : ticket RC4 demande pour $(win.eventdata.serviceName) par $(win.eventdata.targetUserName) [T1558.003]</description>
  <mitre><id>T1558.003</id></mitre>
</rule>
```

- `0x17` : ticket RC4, cible privilégiée du cassage.
- `serviceName` exclut les comptes machine et `krbtgt`, pour ne garder que les comptes de service utilisateur, seuls exploitables.
- **Deux parents.** Le 4769 est traité par `60106`, dont l'enfant `92651` (niveau 0) capte tout événement issu d'une adresse IPv4 distante. Rattachée au seul `60106`, la règle n'était jamais atteinte pour une attaque venue du réseau.

```
60103  Security, audit réussi
 └── 60106  4624, 4769 …                niveau 3
      ├── 92651  adresse IPv4 distante  niveau 0  ← capte le 4769 venant de Kali
      │    └── 100101                   ← cas d'une attaque distante
      └── 100101                        ← cas d'une demande locale
```

### 2.3 Validation et démonstration

Alertes de niveau 12, classées Kerberoasting dans la vue MITRE.

![Alertes 100101](assets/05-alerte-wazuh-rule100101.png)

[![Kerberoasting — attaque puis alerte Wazuh](assets/demo-kerberoasting-detection.gif)](assets/demo-kerberoasting-detection.mp4)

### 2.4 Faux positifs

| Source possible | Fréquence attendue | Traitement |
|---|---|---|
| Application cliente limitée à RC4 accédant à un service à SPN | dépend du parc ; en baisse | identifier le couple client/service et le migrer vers AES plutôt qu'exclure |
| Compte de service sans `msDS-SupportedEncryptionTypes` interrogé par un client ancien | ponctuel | corriger l'attribut du compte (cf. remédiation) |

Aucune alerte parasite pendant toute la durée du lab, le seul compte à SPN étant la cible.

---

## 3. Chasse

### 3.1 Comptes exposés

```powershell
Get-ADUser -Filter 'ServicePrincipalName -like "*"' -Properties ServicePrincipalName, PasswordLastSet, msDS-SupportedEncryptionTypes |
  Select-Object SamAccountName, ServicePrincipalName, PasswordLastSet, msDS-SupportedEncryptionTypes
```

![Comptes à SPN](assets/06-chasse-comptes-spn.png)

- `svc_mssql` : seul compte de service exposé ; `msDS-SupportedEncryptionTypes` vide, donc RC4 accepté.
- `krbtgt` porte un SPN (`kadmin/changepw`) mais n'est pas une cible de Kerberoasting.

### 3.2 Demandes de tickets RC4 passées

```powershell
Get-WinEvent -FilterHashtable @{LogName='Security';Id=4769} |
  ?{ $_.Properties[5].Value -eq 23 -and $_.Properties[2].Value -notmatch '\$$|^krbtgt$' } |
  select @{n='Demandeur';e={$_.Properties[0].Value}}, @{n='Service';e={$_.Properties[2].Value}}, @{n='IP';e={$_.Properties[6].Value}} |
  group Demandeur,Service,IP | select Count,Name
```

![Historique des 4769 RC4](assets/07-chasse-historique-4769.png)

Six demandes de tickets RC4 pour `svc_mssql`, toutes par `j.dupont` depuis Kali : la chasse désigne le compte à protéger et le compte compromis.

---

## 4. Remédiation

```powershell
$pw = -join ((33..126) | Get-Random -Count 30 | % {[char]$_})
Set-ADAccountPassword -Identity svc_mssql -Reset -NewPassword (ConvertTo-SecureString $pw -AsPlainText -Force)
Set-ADUser svc_mssql -Replace @{'msDS-SupportedEncryptionTypes'=24}
```

![Mot de passe aléatoire, AES uniquement](assets/08-remediation-svc-mssql.png)

| | Avant | Après |
|---|---|---|
| Mot de passe | motif saisonnier | 30 caractères aléatoires |
| Chiffrement accepté | RC4 et AES | AES uniquement (`24` = AES128 + AES256) |
| Ticket obtenu | RC4, cassé en moins d'une seconde | AES256, hors de portée d'une attaque par dictionnaire |

Le ticket reste délivrable à tout utilisateur, mais la clé qui le protège dérive désormais d'un secret aléatoire, et le chiffrement AES est bien plus coûteux à attaquer que RC4.

**En production :**
- **gMSA** : mot de passe de 120 caractères généré et renouvelé par Windows ;
- changement du mot de passe de `j.dupont`, identifié comme compromis ;
- désactivation de RC4 à l'échelle du domaine par GPO, après inventaire des applications.

---

## 5. Rejeu

```bash
impacket-GetUserSPNs lab.local/j.dupont:'…' -dc-ip 192.168.56.110 -request -outputfile kerberoast.txt
john --wordlist=saisons.txt kerberoast.txt
```

![Ticket AES non cassé](assets/09-rejeu-ticket-aes-non-casse.png)

- Le ticket est désormais `$krb5tgs$18$` (AES256).
- John, qui cassait le ticket RC4 en moins d'une seconde, ne le traite plus (`No password hashes loaded`).
- Le cassage AES par hashcat (mode `19700`) n'a pas pu être exécuté : mémoire insuffisante sur la VM Kali (2 Go).

Aucune alerte `100101` après la remédiation : le ticket n'est plus en RC4.

![Aucune alerte au rejeu](assets/10-rejeu-aucune-alerte.png)

✅ **Preuve d'efficacité** : le ticket obtenu n'est plus cassable par la méthode qui fonctionnait avant la remédiation.

---

## Incidents et résolution

| Symptôme | Cause | Résolution |
|---|---|---|
| Aucune alerte, pas même `60106` | `92651` (niveau 0) capte les 4769 issus d'une IPv4 distante | `<if_sid>60106, 92651</if_sid>` |
| Attaque lancée, aucun 4769 collecté | agent du DC déconnecté plusieurs minutes après chaque redémarrage du manager | vérification de l'état « Active » avant chaque attaque |
| `dquote>` à la génération de la liste | sous zsh, `!` entre guillemets doubles déclenche l'historique | `!` entre guillemets simples |
| hashcat : `No OpenCL platform found` | ni GPU ni OpenCL dans la VM | John the Ripper sur processeur |
| hashcat AES : `Not enough allocatable device memory` | 2 Go de RAM sur Kali | non contourné (voir Limites) |

## Limites

- **Kerberoasting en AES** : la règle 100101 ne voit que RC4. Deux compléments : un **compte leurre** doté d'un SPN jamais utilisé, dont toute demande de ticket est suspecte quel que soit le chiffrement ; une corrélation sur le volume de 4769 vers des comptes utilisateur depuis une même source.
- **Résistance du ticket AES non mesurée** : le cassage en mode `19700` reste à exécuter sur une machine disposant de plus de mémoire, pour comparer le débit avec RC4.
- **Vol initial** : le scénario part d'un mot de passe utilisateur dérobé ; ce vol relève d'autres détections (connexions inhabituelles de `j.dupont`).
