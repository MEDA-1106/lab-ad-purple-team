# Lab AD Purple Team — Attaque → Détection → Chasse → Remédiation → Rejeu

Lab de cybersécurité **Active Directory orienté Purple Team**. Pour **chaque technique d'attaque**, je déroule la boucle complète en **5 étapes** :

> **Attaque → Détection → Chasse → Remédiation → Rejeu**

La plupart des labs s'arrêtent à « j'attaque, je détecte ». Ici je vais jusqu'à **corriger** la faille et **prouver par le rejeu** que l'attaque ne fonctionne plus. C'est le raisonnement d'un ingénieur détection / purple teamer.

**Où j'en suis :** AS-REP Roasting détecté par une règle Wazuh custom (Attaque ✅ · Détection ✅) · 7 techniques à suivre.

[![AS-REP Roasting — attaque puis alerte Wazuh](techniques/T1558.004-asrep-roasting/assets/demo-asrep-roasting-detection.gif)](techniques/T1558.004-asrep-roasting/assets/demo-asrep-roasting-detection.mp4)

*AS-REP Roasting lancé depuis Kali, puis alerte custom 100100 (niveau 12, MITRE T1558.004) dans Wazuh. Détail : [`techniques/T1558.004-asrep-roasting/`](techniques/T1558.004-asrep-roasting/).*

---

## 🎯 Objectif

- Construire **mon propre contrôleur de domaine Windows**, le rendre **volontairement vulnérable**, puis traiter **6 à 8 techniques AD à fond** (profondeur > largeur).
- Démontrer une chaîne complète : offensive (Kali) → détection (Sysmon + Wazuh) → chasse proactive → durcissement → preuve d'efficacité.
- **J'introduis moi-même les failles**, donc je sais exactement quoi corriger et le rejeu prouve que c'est réglé.

---

## 🧱 Architecture

```
[Kali attaquant] --attaque--> [DC01 Windows Server 2022]   (AD « lab.local » rendu vulnérable)
   192.168.56.x                      192.168.56.110
                                        |
                                     logs (Sysmon + Security eventchannel)
                                        v
                          [wazuh-lab : Wazuh manager + indexer + dashboard]
                                     192.168.56.11
```

| VM | Rôle | OS | IP |
|---|---|---|---|
| `DC01` | Contrôleur de domaine `lab.local`, cible | Windows Server 2022 | 192.168.56.110 |
| `wazuh-lab` | SIEM dédié (Wazuh all-in-one 4.9) | Ubuntu Server 22.04 | 192.168.56.11 |
| `kali` | Machine attaquante | Kali Linux | 192.168.56.x |

Réseau host-only `192.168.56.0/24`, hôte 16 Go de RAM (travail par phases).

---

## 🔁 Méthodologie — les 5 étapes, pour CHAQUE technique

| Étape | Livrable | Ce que ça prouve |
|---|---|---|
| **1. Attaque** | commande depuis Kali + capture | compétence offensive |
| **2. Détection** | events Windows/Sysmon → **règle Wazuh custom** + alerte dashboard | detection engineering |
| **3. Chasse** | **requête de hunting** proactive (sans dépendre de l'alerte) | posture proactive |
| **4. Remédiation** | **durcissement AD** (GPO/config) + le « pourquoi » | je sais sécuriser, pas juste détecter |
| **5. Rejeu** | je rejoue l'attaque → **« ça ne marche plus »** | preuve d'efficacité ✅ |

---

## 🧩 Techniques traitées

| # | Technique | Outil (Kali) | Détection (event) | Remédiation | MITRE | Statut |
|---|---|---|---|---|---|---|
| 1 | [AS-REP Roasting](techniques/T1558.004-asrep-roasting/) | Impacket `GetNPUsers` | 4768 sans pré-auth (0) + RC4 (0x17) → règle 100100 | activer la pré-auth Kerberos | T1558.004 | 🔄 2/5 |
| 2 | Kerberoasting | Impacket `GetUserSPNs` | 4769 chiffrement RC4 (0x17) | gMSA, AES-only | T1558.003 | ⬜ |
| 3 | Énumération BloodHound | SharpHound / bloodhound-python | requêtes LDAP massives | réduire droits, tiering | T1087 / T1069 | ⬜ |
| 4 | Password spraying | NetExec | pics d'échecs 4625 | politique MDP, lockout, MFA | T1110.003 | ⬜ |
| 5 | Pass-the-Hash | NetExec | logon type 9 / NTLM anormal | LAPS, désactiver NTLM, tiering | T1550.002 | ⬜ |
| 6 | Abus d'ACL | bloodyAD / PowerView | 5136 modification d'ACL | nettoyer les ACL dangereuses | T1484 | ⬜ |
| 7 | DCSync | Impacket `secretsdump` / mimikatz | 4662 réplication hors DC | retirer droits DS-Replication | T1003.006 | ⬜ |
| 8 | LLMNR poisoning | Responder | requêtes LLMNR / NTLM anormal | désactiver LLMNR/NBT-NS (GPO) | T1557.001 | ⬜ |

*(Statut : ⬜ à faire · 🔄 en cours · ✅ bouclé — mis à jour au fil du projet.)*

---

## 🗂️ Structure du repo

```
.
├── README.md                     ← ce fichier
├── TEMPLATE.md                   ← squelette des 5 étapes (à copier par technique)
├── 00-infrastructure/            ← setup DC, Vulnerable-AD, détection
│   ├── README.md                 ← les trois étapes du montage
│   └── assets/                   ← captures de l'installation
├── techniques/                   ← un dossier par technique (suit TEMPLATE.md)
│   ├── T1558.004-asrep-roasting/
│   │   ├── README.md             ← les 5 étapes, la règle, les problèmes rencontrés
│   │   └── assets/               ← captures, vidéo de démo et son aperçu GIF
│   ├── T1558.003-kerberoasting/
│   └── ...
├── detections/
│   └── local_rules.xml           ← toutes les règles Wazuh custom
├── hunting/                      ← requêtes de chasse
└── assets/                       ← captures, GIFs, matrice ATT&CK Navigator
```

---

## 🔧 Mise en vulnérabilité

L'AD est rendu vulnérable via le script **[Vulnerable-AD](https://github.com/safebuffer/vulnerable-AD)** (safebuffer / WazeHell), qui injecte : comptes kerberoastables, AS-REP roastables, droits DCSync, ACL faibles, mots de passe par défaut/dans les descriptions, SMB signing désactivé. Détails dans [`00-infrastructure/`](00-infrastructure/README.md).

---

## 👤 Auteur

Projet portfolio — **Adem Romdhane**, BUT3 Réseaux & Télécoms, parcours Cybersécurité (IUT Auxerre).
