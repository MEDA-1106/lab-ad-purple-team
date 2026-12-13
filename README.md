# Lab AD Purple Team — Attaque → Détection → Chasse → Remédiation → Rejeu

![Wazuh](https://img.shields.io/badge/Wazuh-4.9.2-blue)
![Windows Server](https://img.shields.io/badge/Windows_Server-2022-0078D6)
![Active Directory](https://img.shields.io/badge/Active_Directory-lab.local-0078D6)
![Sysmon](https://img.shields.io/badge/Sysmon-SwiftOnSecurity-5C2D91)
![Kali Linux](https://img.shields.io/badge/Kali_Linux-attaquant-557C94)
![Impacket](https://img.shields.io/badge/Impacket-0.14.0-orange)
![MITRE ATT&CK](https://img.shields.io/badge/MITRE_ATT%26CK-mapp%C3%A9-red)
![VirtualBox](https://img.shields.io/badge/VirtualBox-host--only-183A61)

> Projet portfolio — BUT Réseaux & Télécommunications, parcours Cybersécurité, IUT d'Auxerre

Lab de cybersécurité **Active Directory orienté Purple Team**. Pour **chaque technique d'attaque**, je déroule la boucle complète en **5 étapes** :

> **Attaque → Détection → Chasse → Remédiation → Rejeu**

La plupart des labs s'arrêtent à « j'attaque, je détecte ». Ici je vais jusqu'à **corriger** la faille et **prouver par le rejeu** que l'attaque ne fonctionne plus. C'est le raisonnement d'un ingénieur détection / purple teamer.

**Où j'en suis :** AS-REP Roasting et Kerberoasting bouclés de bout en bout (5/5) · 6 techniques à suivre.

---

## Objectif

- Construire **mon propre contrôleur de domaine Windows**, le rendre **volontairement vulnérable**, puis traiter **6 à 8 techniques AD à fond** (profondeur > largeur).
- Démontrer une chaîne complète : offensive (Kali) → détection (Sysmon + Wazuh) → chasse proactive → durcissement → preuve d'efficacité.
- **J'introduis moi-même les failles**, donc je sais exactement quoi corriger et le rejeu prouve que c'est réglé.

---

## Architecture

```mermaid
flowchart LR
    subgraph HOST["Hôte — VirtualBox · host-only vboxnet0 · 192.168.56.0/24"]
        direction LR

        subgraph ATK["Zone attaquant"]
            KALI["Kali Linux<br/>192.168.56.109<br/>Impacket · hashcat"]
        end

        subgraph CIBLE["Zone cible"]
            DC01["DC01 — Windows Server 2022<br/>AD lab.local · 192.168.56.110<br/>rendu vulnérable (Vulnerable-AD)<br/>Sysmon · audit avancé<br/>agent Wazuh 001"]
        end

        subgraph SOC["Zone SOC"]
            WAZUH["wazuh-lab — Wazuh 4.9.2<br/>manager · indexer · dashboard<br/>192.168.56.11<br/>règles custom 1001xx"]
        end
    end

    KALI -. "attaques AD<br/>Kerberos 88 · LDAP 389 · SMB 445" .-> DC01
    DC01 -- "1514/tcp<br/>Security + Sysmon" --> WAZUH

    classDef atk fill:#fde8e8,stroke:#c0392b,color:#000
    classDef cible fill:#fff4e0,stroke:#d68910,color:#000
    classDef soc fill:#e8f1fd,stroke:#2e64b0,color:#000
    class KALI atk
    class DC01 cible
    class WAZUH soc
```

| VM | Rôle | OS | IP |
|---|---|---|---|
| `DC01` | Contrôleur de domaine `lab.local`, cible | Windows Server 2022 | 192.168.56.110 |
| `wazuh-lab` | SIEM dédié (Wazuh all-in-one 4.9) | Ubuntu Server 22.04 | 192.168.56.11 |
| `kali` | Machine attaquante | Kali Linux | 192.168.56.109 |

Réseau host-only `192.168.56.0/24`, hôte 16 Go de RAM (travail par phases).

### Stack

| Composant | Rôle | Version |
|-----------|------|---------|
| Wazuh manager · indexer · dashboard | SIEM : collecte, règles custom, alertes, Threat Hunting | 4.9.2 |
| Agent Wazuh (DC01) | Envoi des journaux Security et Sysmon au manager | 4.9.2 |
| Sysmon (config SwiftOnSecurity) | Télémétrie Windows détaillée | Sysinternals |
| Audit avancé Windows (`auditpol`) | Événements Kerberos, comptes, réplication (4768, 4769, 4662…) | Windows Server 2022 |
| Vulnerable-AD | Injection des failles AD (AS-REP, Kerberoast, DCSync, ACL…) | safebuffer |
| Impacket | Attaques Kerberos depuis Kali (`GetNPUsers`, `GetUserSPNs`, `secretsdump`) | 0.14.0 |
| hashcat | Cassage hors ligne des hashs récupérés | Kali |
| VirtualBox | Hyperviseur, réseau host-only du lab | — |

---

## Méthodologie — les 5 étapes, pour CHAQUE technique

| Étape | Livrable | Ce que ça prouve |
|---|---|---|
| **1. Attaque** | commande depuis Kali + capture | compétence offensive |
| **2. Détection** | events Windows/Sysmon → **règle Wazuh custom** + alerte dashboard | detection engineering |
| **3. Chasse** | **requête de hunting** proactive (sans dépendre de l'alerte) | posture proactive |
| **4. Remédiation** | **durcissement AD** (GPO/config) + le « pourquoi » | je sais sécuriser, pas juste détecter |
| **5. Rejeu** | je rejoue l'attaque → **« ça ne marche plus »** | preuve d'efficacité ✅ |

---

## Techniques traitées

| # | Technique | Outil (Kali) | Détection (event) | Remédiation | MITRE | Statut |
|---|---|---|---|---|---|---|
| 1 | [AS-REP Roasting](techniques/T1558.004-asrep-roasting/) | Impacket `GetNPUsers` | 4768 sans pré-auth (0) + RC4 (0x17) → règle 100100 | activer la pré-auth Kerberos | T1558.004 | ✅ 5/5 |
| 2 | [Kerberoasting](techniques/T1558.003-kerberoasting/) | Impacket `GetUserSPNs` | 4769 RC4 (0x17) vers un compte utilisateur → règle 100101 | mot de passe aléatoire long, AES uniquement (gMSA en production) | T1558.003 | ✅ 5/5 |
| 3 | Énumération BloodHound | SharpHound / bloodhound-python | requêtes LDAP massives | réduire droits, tiering | T1087 / T1069 | ⬜ |
| 4 | Password spraying | NetExec | pics d'échecs 4625 | politique MDP, lockout, MFA | T1110.003 | ⬜ |
| 5 | Pass-the-Hash | NetExec | logon type 9 / NTLM anormal | LAPS, désactiver NTLM, tiering | T1550.002 | ⬜ |
| 6 | Abus d'ACL | bloodyAD / PowerView | 5136 modification d'ACL | nettoyer les ACL dangereuses | T1484 | ⬜ |
| 7 | DCSync | Impacket `secretsdump` / mimikatz | 4662 réplication hors DC | retirer droits DS-Replication | T1003.006 | ⬜ |
| 8 | LLMNR poisoning | Responder | requêtes LLMNR / NTLM anormal | désactiver LLMNR/NBT-NS (GPO) | T1557.001 | ⬜ |

*(Statut : ⬜ à faire · 🔄 en cours · ✅ bouclé — mis à jour au fil du projet.)*

---

## Démos vidéo

Chaque aperçu est cliquable et ouvre la vidéo complète.

#### 1 · AS-REP Roasting — `GetNPUsers` → alerte Wazuh
Demande de TGT sans pré-authentification depuis Kali : le hash RC4 est récupéré, puis la règle custom 100100 lève une alerte niveau 12 (MITRE T1558.004).

[![AS-REP Roasting — attaque puis alerte Wazuh](techniques/T1558.004-asrep-roasting/assets/demo-asrep-roasting-detection.gif)](techniques/T1558.004-asrep-roasting/assets/demo-asrep-roasting-detection.mp4)

#### 2 · Kerberoasting — `GetUserSPNs` → alerte Wazuh
Avec le compte d'un utilisateur standard, demande d'un ticket de service pour `svc_mssql` : le ticket RC4 est récupéré, puis la règle custom 100101 lève une alerte niveau 12 (MITRE T1558.003).

[![Kerberoasting — attaque puis alerte Wazuh](techniques/T1558.003-kerberoasting/assets/demo-kerberoasting-detection.gif)](techniques/T1558.003-kerberoasting/assets/demo-kerberoasting-detection.mp4)

---

## Structure du repo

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

## Mise en vulnérabilité

L'AD est rendu vulnérable via le script **[Vulnerable-AD](https://github.com/safebuffer/vulnerable-AD)** (safebuffer / WazeHell), qui injecte : comptes kerberoastables, AS-REP roastables, droits DCSync, ACL faibles, mots de passe par défaut/dans les descriptions, SMB signing désactivé. Détails dans [`00-infrastructure/`](00-infrastructure/README.md).

---

## Auteur

Projet portfolio — **Adem Romdhane**, BUT3 Réseaux & Télécoms, parcours Cybersécurité (IUT Auxerre).
