# Nom de la technique — Txxxx

> Modèle de documentation d'une technique. Copier ce fichier dans `techniques/Txxxx-nom/README.md`, ranger les captures et la démo dans `techniques/Txxxx-nom/assets/`, puis remplir chaque section.
> Exemple complet : [Kerberoasting](techniques/T1558.003-kerberoasting/).

**Statut :** ⬜ à faire — Attaque ⬜ · Détection ⬜ · Chasse ⬜ · Remédiation ⬜ · Rejeu ⬜ (JJ/MM/AAAA)

Ce que fait l'attaque en deux ou trois phrases, quelle mauvaise configuration la rend possible dans le lab, et le **point clé défensif** (ce que la détection native ne voit pas, le piège rencontré).

```
Kali : commande de l'attaque
   → ce qui se passe côté réseau / AD
   → ce que DC01 journalise (Event xxxx)
   → agent Wazuh → manager (chaîne de règles → règle custom 1001xx) → dashboard
```

## Environnement

| Élément | Valeur |
|---|---|
| Cible | compte / objet visé, et sa faiblesse |
| Point de départ | accès dont dispose l'attaquant au début |
| Attaquant | Kali Linux `192.168.56.109`, outils et versions |
| Journal source | journal et Event ID (sous-catégorie d'audit à activer si besoin) |
| Wazuh | manager 4.9.2 `wazuh-lab` (`192.168.56.11`), agent `DC01` (ID 001) |

**MITRE ATT&CK :** Tactique · Technique (`Txxxx`)

---

## 0. Préparation *(si nécessaire)*

Audit ou journal à activer pour que l'attaque laisse une trace, reconnaissance préalable.

```powershell
# commande
```

---

## 1. Attaque

```bash
# commande depuis Kali
```

![Résultat de l'attaque](assets/01-attaque-xxx.png)

Ce que l'attaquant récupère (hash, droits, accès…) et pourquoi c'est grave.

---

## 2. Détection

### 2.1 Ce que Wazuh voit nativement

Règles natives déclenchées (ou absence d'alerte) et leurs limites.

### 2.2 La signature dans l'event

| Champ | Usage normal | Attaque |
|---|---|---|
| `champ` | valeur habituelle | **valeur suspecte** |

### 2.3 Règle custom

Dans `/var/ossec/etc/rules/local_rules.xml` sur le manager (copie dans [`../../detections/local_rules.xml`](../../detections/local_rules.xml)) :

```xml
<rule id="1001xx" level="12">
  <if_sid>xxxxx</if_sid>
  <field name="win.system.eventID">^xxxx$</field>
  <description>Technique detectee : ... [Txxxx]</description>
  <mitre>
    <id>Txxxx</id>
  </mitre>
</rule>
```

Les réglages, un par ligne, avec leur raison. Expliquer le choix du parent (`if_sid`) : la règle native la plus profonde qui capte l'event.

```bash
sudo /var/ossec/bin/wazuh-analysisd -t && sudo systemctl restart wazuh-manager
```

Attendre que l'agent DC01 soit « Active » avant de rejouer l'attaque.

### 2.4 Validation et démo

Dashboard **Threat Hunting**, filtre `rule.id:1001xx` : niveau, technique MITRE.

![Alerte dans Wazuh](assets/0x-alerte-wazuh-rule1001xx.png)

Cliquer sur l'aperçu pour ouvrir la vidéo.

[![Technique — attaque puis alerte Wazuh](assets/demo-xxx-detection.gif)](assets/demo-xxx-detection.mp4)

---

## 3. Chasse

Une question par sous-partie (qui est exposé ? qui a déjà été visé ? l'attaque a-t-elle réussi ?), avec la requête dans le dashboard Wazuh (onglet **Events**) ou en PowerShell sur DC01.

```
requête DQL ou PowerShell
```

![Résultat de la chasse](assets/0x-chasse-xxx.png)

Ce qu'elle remonte et ce qu'on en conclut (compte compromis, machine à isoler…).

---

## 4. Remédiation

```powershell
# durcissement appliqué
```

![Remédiation appliquée](assets/0x-remediation-xxx.png)

| | Avant | Après |
|---|---|---|
| paramètre | valeur faible | valeur durcie |

**Pourquoi ça corrige :** le lien entre le changement et l'attaque.

**En production, on ajouterait :**
- mesure complémentaire ;
- mesure complémentaire.

---

## 5. Rejeu

La **même commande** qu'à l'étape 1 :

```bash
# commande
```

![Rejeu : l'attaque échoue](assets/0x-rejeu-xxx.png)

Côté SIEM : nouvelle alerte attendue ou non, et pourquoi.

✅ **Preuve d'efficacité** : ce que le rejeu démontre.

---

## Problèmes rencontrés

| Symptôme | Cause | Solution |
|---|---|---|
| ce qu'on a observé | pourquoi | ce qui a réglé le problème |

## Limites et suite

- Ce que la règle ne voit pas (variante de l'attaque, contournement).
- Ce que la remédiation ne couvre pas.
- Prolongement possible.

---

### Conventions

- **Captures** : `NN-etape-description.png` dans `assets/`, numérotées dans l'ordre de la doc (`01-attaque-…`, `05-alerte-wazuh-rule1001xx`, `09-rejeu-…`).
- **Démo** : `demo-<technique>-detection.mp4` (compressée, sans son) + aperçu `.gif` cliquable, car GitHub ne lit pas les vidéos du dépôt.
- **Règles** : IDs à partir de `100100`, une par technique, avec la balise `<mitre>` ; chaque règle est copiée dans `detections/local_rules.xml` avec un commentaire.
- **Titres sans emoji** ; les vérifications se font dans le dashboard Wazuh, le terminal ne sert qu'aux events de niveau 0, invisibles dans l'interface.
