# Lab AD Purple Team

**Émulation d'attaques Active Directory et ingénierie de détection, de l'exploitation jusqu'à la preuve de remédiation.**

![Windows Server](https://img.shields.io/badge/Windows_Server-2022-1E1B2E?style=flat-square&logo=windows&logoColor=white)
![Active Directory](https://img.shields.io/badge/Active_Directory-lab.local-1E1B2E?style=flat-square)
![Wazuh](https://img.shields.io/badge/Wazuh-4.9.2-5B3FB5?style=flat-square)
![Sysmon](https://img.shields.io/badge/Sysmon-SwiftOnSecurity-5B3FB5?style=flat-square)
![Impacket](https://img.shields.io/badge/Impacket-0.14.0-8E2C48?style=flat-square)
![Kali Linux](https://img.shields.io/badge/Kali_Linux-offensif-8E2C48?style=flat-square&logo=kalilinux&logoColor=white)
![MITRE ATT&CK](https://img.shields.io/badge/MITRE_ATT%26CK-8_techniques-C0392B?style=flat-square)
[![Licence MIT](https://img.shields.io/badge/licence-MIT-3A3352?style=flat-square)](LICENSE)

`7 techniques validées sur 8` · `10 règles Wazuh personnalisées` · `7 démonstrations vidéo` · `100 % des remédiations prouvées par rejeu`

---

## Résumé

Un contrôleur de domaine Windows Server 2022, volontairement affaibli, sert de terrain d'entraînement à une démarche purple team complète. Chaque technique d'attaque est exécutée depuis un poste offensif, détectée par une règle Wazuh écrite pour l'occasion, recherchée a posteriori dans les journaux, corrigée sur l'annuaire, puis rejouée à l'identique pour démontrer que la correction tient.

Le dernier point fait la différence : une détection sans remédiation laisse la faille ouverte, et une remédiation sans rejeu reste une hypothèse. Ici, chaque correction est vérifiée par l'échec de l'attaque qui fonctionnait avant elle.

---

## Cycle de traitement

```mermaid
%%{init: {'theme':'base','themeVariables':{'primaryColor':'#1E1B2E','primaryTextColor':'#F4F1FA','primaryBorderColor':'#5B3FB5','lineColor':'#8B7FB8','fontFamily':'monospace'}}}%%
flowchart LR
    A(["01 · ATTAQUE<br/>exploitation depuis Kali"]) --> D(["02 · DÉTECTION<br/>règle Wazuh dédiée"])
    D --> H(["03 · CHASSE<br/>périmètre et comptes touchés"])
    H --> R(["04 · REMÉDIATION<br/>durcissement de l'annuaire"])
    R --> V(["05 · REJEU<br/>même attaque, échec attendu"])
    V -. "écart constaté :<br/>nouvelle itération" .-> R

    classDef red fill:#3A1420,stroke:#C0392B,color:#F4F1FA
    classDef blue fill:#14213A,stroke:#3B6FD8,color:#F4F1FA
    classDef purple fill:#241A3D,stroke:#8E6BE8,color:#F4F1FA
    class A red
    class D,H blue
    class R,V purple
```

| Étape | Livrable | Critère de validation |
|---|---|---|
| **Attaque** | commande reproductible, résultat capturé | l'attaquant obtient un secret, un accès ou une cartographie |
| **Détection** | règle Wazuh personnalisée, mappée MITRE ATT&CK | alerte levée sur l'attaque, pas sur l'activité normale |
| **Chasse** | requête dans le dashboard ou sur le DC | identification des comptes exposés et des actions passées de l'attaquant |
| **Remédiation** | modification de configuration, justifiée | la cause de la faille est supprimée, pas seulement le symptôme |
| **Rejeu** | même commande qu'à l'étape 1 | l'attaque échoue ; la détection reste opérationnelle |

Le retour du rejeu vers la remédiation n'est pas théorique : sur l'énumération BloodHound, le premier rejeu a révélé que l'ancien mot de passe restait accepté en NTLM pendant 60 minutes, ce qui a imposé une seconde remédiation.

---

## Environnement

```mermaid
%%{init: {'theme':'base','themeVariables':{'primaryColor':'#1E1B2E','primaryTextColor':'#F4F1FA','primaryBorderColor':'#5B3FB5','lineColor':'#8B7FB8','clusterBkg':'#0F0D17','clusterBorder':'#3A3352','fontFamily':'monospace'}}}%%
flowchart LR
    subgraph NET["192.168.56.0/24 · réseau isolé (host-only)"]
        KALI{{"KALI · .109<br/>Impacket · NetExec<br/>bloodhound-python · John"}}
        DC[("DC01 · .110<br/>Windows Server 2022 · lab.local<br/>audit avancé · Sysmon · journal 1644<br/>agent Wazuh")]
        SIEM[/"WAZUH-LAB · .11<br/>manager · indexer · dashboard<br/>règles 100100 → 100109"/]
    end

    KALI == "Kerberos 88 · LDAP 389 · SMB 445 · DRSUAPI" ==> DC
    DC -- "événements · 1514/tcp" --> SIEM
    SIEM -. "remédiation guidée par l'alerte" .-> DC

    classDef off fill:#3A1420,stroke:#C0392B,color:#F4F1FA
    classDef tgt fill:#241A3D,stroke:#8E6BE8,color:#F4F1FA
    classDef def fill:#14213A,stroke:#3B6FD8,color:#F4F1FA
    class KALI off
    class DC tgt
    class SIEM def
```

| Hôte | Rôle | Système | Adresse |
|---|---|---|---|
| `DC01` | Contrôleur du domaine `lab.local`, cible | Windows Server 2022 | 192.168.56.110 |
| `wazuh-lab` | SIEM dédié au lab | Ubuntu Server 22.04, Wazuh 4.9.2 all-in-one | 192.168.56.11 |
| `kali` | Poste offensif | Kali Linux | 192.168.56.109 |

### Composants

| Composant | Fonction |
|---|---|
| **Vulnerable-AD** | Injection des faiblesses : comptes sans pré-authentification Kerberos, comptes de service à SPN, droits de réplication, ACL permissives, mots de passe faibles |
| **Audit avancé Windows** | Journalisation Kerberos (4768, 4769), ouvertures de session (4624, 4625), accès à l'annuaire (4662) |
| **Journal Directory Service** | Requêtes LDAP (1644), activé pour la détection de l'énumération |
| **Sysmon** | Télémétrie système (processus, réseau, accès à LSASS) |
| **Wazuh 4.9.2** | Collecte, règles personnalisées, corrélation par fréquence, Threat Hunting |
| **Impacket · NetExec · bloodhound-python** | Outillage offensif depuis Kali |

---

## Couverture

![Couverture MITRE ATT&CK](assets/attack-coverage.svg)

Calque interactif : [ouvrir dans ATT&CK Navigator](https://mitre-attack.github.io/attack-navigator/#layerURL=https%3A%2F%2Fraw.githubusercontent.com%2FMEDA-1106%2Flab-ad-purple-team%2Fmain%2Fdetections%2Fattack-navigator-layer.json) · source : [`detections/attack-navigator-layer.json`](detections/attack-navigator-layer.json)

| Technique | MITRE ATT&CK | Signal exploité | Règle | Remédiation | État |
|---|---|---|---|---|---|
| [AS-REP Roasting](techniques/T1558.004-asrep-roasting/) | T1558.004 | 4768 sans pré-authentification, chiffrement RC4 | `100100` | pré-authentification Kerberos rétablie | ✅ |
| [Kerberoasting](techniques/T1558.003-kerberoasting/) | T1558.003 | 4769 RC4 vers un compte de service | `100101` | mot de passe aléatoire de 30 caractères, AES uniquement | ✅ |
| [DCSync](techniques/T1003.006-dcsync/) | T1003.006 | 4662 droits de réplication demandés par un compte non-DC | `100102` | droits de réplication retirés, double réinitialisation de `krbtgt` | ✅ |
| [Password spraying](techniques/T1110.003-password-spraying/) | T1110.003 | 4625 sur 10 comptes distincts depuis une même source | `100103` | verrouillage, longueur minimale 12 | ✅ |
| [Énumération BloodHound](techniques/T1087-bloodhound/) | T1087.002 · T1069.002 | 1644 : rafale de requêtes LDAP réseau | `100104` · `100105` | compte compromis désactivé, période de grâce NTLM supprimée | ✅ |
| [Abus d'ACL](techniques/T1484-acl-abuse/) | T1484 · T1098 | 4728 par un compte non administrateur, groupe sensible | `100106` · `100107` | chemins d'ACL supprimés, `DnsAdmins` vidé | ✅ |
| [Pass-the-Hash](techniques/T1550.002-pass-the-hash/) | T1550.002 · T1047 | 4624 NTLM d'un administrateur, Sysmon 1 wmiexec | `100108` · `100109` | compte dans Protected Users (NTLM interdit) | ✅ |
| LLMNR poisoning | T1557.001 | résolution de noms empoisonnée, NTLM | — | — | à venir |

Toutes les règles sont regroupées et commentées dans [`detections/local_rules.xml`](detections/local_rules.xml), avec les listes de référence qu'elles utilisent dans [`detections/lists/`](detections/lists/).

### Constats techniques

Plusieurs détections n'ont fonctionné qu'après analyse de l'arbre de règles Wazuh, un point rarement documenté :

- **Règles natives de niveau 0 qui interceptent les événements.** Wazuh n'évalue que les enfants de la première règle correspondante. Le 4769 du Kerberoasting était capté par la règle `92651`, le 1644 de BloodHound par la règle `60009` ; les règles personnalisées ont dû être rattachées à ces parents.
- **Détection native insuffisante.** Le password spraying déclenchait la règle `60204` sans distinguer un spraying d'une simple erreur de saisie répétée ; la règle `100103` corrèle la source et la diversité des comptes visés.
- **Corrélation absente.** Le Pass-the-Hash produisait nativement une connexion de niveau 6 et une exécution de niveau 3 ; l'abus d'ACL, deux ajouts à des groupes de niveau 5. Les règles personnalisées s'appuient sur des listes de référence (comptes d'administration, groupes sensibles) pour rendre ces événements lisibles.
- **Remédiation mise en défaut par le rejeu.** Le changement de mot de passe d'un compte compromis ne coupe pas l'accès NTLM pendant 60 minutes (`OldPasswordAllowedPeriod`) ; seule la désactivation du compte l'interrompt immédiatement.

---

## Démonstrations

Chaque aperçu ouvre la vidéo complète : attaque depuis Kali, puis alerte dans le dashboard Wazuh.

### 1. AS-REP Roasting

`GetNPUsers` demande un TGT pour un compte sans pré-authentification Kerberos et récupère un hash RC4 ; la règle 100100 lève une alerte de niveau 12.

[![AS-REP Roasting](techniques/T1558.004-asrep-roasting/assets/demo-asrep-roasting-detection.gif)](techniques/T1558.004-asrep-roasting/assets/demo-asrep-roasting-detection.mp4)

### 2. Kerberoasting

Avec un compte utilisateur standard, `GetUserSPNs` obtient un ticket de service RC4 pour `svc_mssql` ; la règle 100101 lève une alerte de niveau 12.

[![Kerberoasting](techniques/T1558.003-kerberoasting/assets/demo-kerberoasting-detection.gif)](techniques/T1558.003-kerberoasting/assets/demo-kerberoasting-detection.mp4)

### 3. DCSync

Un compte doté des droits de réplication se fait passer pour un contrôleur de domaine et extrait le hash de `krbtgt` ; la règle 100102 lève une alerte de niveau 14.

[![DCSync](techniques/T1003.006-dcsync/assets/demo-dcsync-detection.gif)](techniques/T1003.006-dcsync/assets/demo-dcsync-detection.mp4)

### 4. Password spraying

Un mot de passe saisonnier testé sur les 104 comptes du domaine compromet deux comptes ; la règle 100103 lève une alerte de niveau 12.

[![Password spraying](techniques/T1110.003-password-spraying/assets/demo-password-spraying-detection.gif)](techniques/T1110.003-password-spraying/assets/demo-password-spraying-detection.mp4)

### 5. Énumération BloodHound

Collecte complète de l'annuaire avec un compte standard ; la rafale de requêtes LDAP (événement 1644) déclenche la règle 100105, niveau 10.

[![Énumération BloodHound](techniques/T1087-bloodhound/assets/demo-bloodhound-detection.gif)](techniques/T1087-bloodhound/assets/demo-bloodhound-detection.mp4)

### 6. Abus d'ACL

Une utilisatrice sans privilège s'ajoute à `accounting`, puis à `Senior management`, imbriqué dans `DnsAdmins` ; les règles 100106 (niveau 10) et 100107 (niveau 14) qualifient l'auteur et la sensibilité du groupe.

[![Abus d'ACL](techniques/T1484-acl-abuse/assets/demo-acl-abuse-detection.gif)](techniques/T1484-acl-abuse/assets/demo-acl-abuse-detection.mp4)

### 7. Pass-the-Hash

Le hash NTLM du compte `Administrateur` ouvre une exécution de commande sur le DC par WMI ; la règle 100108 signale l'authentification, la règle 100109 (niveau 12) l'exécution relevée par Sysmon.

[![Pass-the-Hash](techniques/T1550.002-pass-the-hash/assets/demo-pass-the-hash-detection.gif)](techniques/T1550.002-pass-the-hash/assets/demo-pass-the-hash-detection.mp4)

---

## Organisation du dépôt

```
.
├── 00-infrastructure/    construction du DC, mise en vulnérabilité, instrumentation (setup-lab.ps1)
├── techniques/           un dossier par technique : documentation, captures, démonstration
├── detections/           règles Wazuh, listes de référence (CDB), calque ATT&CK Navigator
├── assets/               matrice de couverture
├── TEMPLATE.md           structure commune à chaque technique
└── LICENSE               MIT
```

La mise en place complète, de la promotion du contrôleur de domaine à la remontée des événements dans Wazuh, est décrite dans [`00-infrastructure/`](00-infrastructure/README.md).

---

> [!WARNING]
> Environnement isolé, sans accès Internet entrant, monté à des fins de formation et de recherche en détection. Les techniques décrites ne doivent être reproduites que sur une infrastructure dont on a la responsabilité.

---

<div align="center">

**Adem Romdhane** · Cybersécurité défensive et Active Directory

[![LinkedIn](https://img.shields.io/badge/LinkedIn-Adem_Romdhane-0A66C2?style=flat-square&logo=linkedin&logoColor=white)](https://www.linkedin.com/in/adem-romdhane-6365b9316/)
[![GitHub](https://img.shields.io/badge/GitHub-MEDA--1106-1E1B2E?style=flat-square&logo=github&logoColor=white)](https://github.com/MEDA-1106)
[![Home SOC](https://img.shields.io/badge/Projet-Home_SOC-5B3FB5?style=flat-square)](https://github.com/MEDA-1106/home_soc)

</div>
