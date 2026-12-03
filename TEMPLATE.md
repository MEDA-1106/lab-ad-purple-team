# [Txxxx] Nom de la technique

> Copier ce fichier dans `techniques/Txxxx-nom/README.md` et remplir chaque section.

## Contexte

Ce que fait l'attaque, pourquoi elle fonctionne ici (quelle misconfig l'autorise), et la cible dans le lab (ex. compte `svc_mssql`).

**MITRE ATT&CK :** Tactique · Technique (`Txxxx`)

---

## 1. Attaque

Commande(s) depuis Kali + capture du résultat.

```bash
# commande
```

![capture attaque](../../assets/Txxxx-attaque.png)

Résultat : ce qu'on récupère (hash, droits, accès…).

---

## 2. Détection

- **Events déclenchés** : Windows / Sysmon (ex. 4769 chiffrement RC4).
- **Règle Wazuh custom** (extrait de `local_rules.xml`) :

```xml
<rule id="1003xx" level="10">
  <!-- ... -->
  <description>LAB AD - ...</description>
  <mitre><id>Txxxx</id></mitre>
</rule>
```

- **Alerte dans le dashboard** :

![capture alerte](../../assets/Txxxx-alerte.png)

---

## 3. Chasse (hunting)

Requête proactive qui retrouve la technique **sans dépendre de l'alerte**.

```
# requête de hunting
```

Ce qu'elle remonte et comment l'interpréter.

---

## 4. Remédiation

Durcissement appliqué (GPO / config) + **le pourquoi**.

| | Avant | Après |
|---|---|---|
| Config | … | … |
| Risque | exploitable | corrigé |

Commande / GPO appliquée :

```powershell
# remédiation
```

---

## 5. Rejeu

Je rejoue **exactement la même attaque** après remédiation.

```bash
# même commande qu'en étape 1
```

Résultat : **échec** (ou bruit/alerte immédiate). Capture à l'appui.

![capture rejeu](../../assets/Txxxx-rejeu.png)

✅ **Preuve d'efficacité** : la technique ne fonctionne plus / est détectée instantanément.
