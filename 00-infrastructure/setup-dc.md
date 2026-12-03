# Mise en place du contrôleur de domaine

Objectif : construire **mon propre contrôleur de domaine Windows** qui servira de cible, plutôt que d'utiliser un lab clé-en-main (GOAD trop lourd pour 16 Go). Monter et mal configurer l'AD moi-même montre plus de maîtrise et me permet de savoir exactement quoi corriger ensuite.

## VM

- **Windows Server 2022 Standard (Évaluation, expérience de bureau)** sous VirtualBox
- 4 Go RAM · 2 vCPU · disque 50 Go
- 2 cartes réseau : **NAT** (accès internet) + **host-only `vboxnet0`** (réseau du lab)

## Réseau

Carte host-only en **IP statique**, DNS pointant sur elle-même (prérequis d'un DC) :

```powershell
Set-NetIPInterface -InterfaceAlias "Ethernet 2" -Dhcp Disabled
New-NetIPAddress -InterfaceAlias "Ethernet 2" -IPAddress 192.168.56.110 -PrefixLength 24
Set-DnsClientServerAddress -InterfaceAlias "Ethernet 2" -ServerAddresses 127.0.0.1
Rename-Computer -NewName "DC01" -Restart
```

## Promotion en contrôleur de domaine

Installation du rôle AD DS puis création de la forêt `lab.local` :

```powershell
Install-WindowsFeature AD-Domain-Services -IncludeManagementTools

Install-ADDSForest `
  -DomainName "lab.local" `
  -DomainNetbiosName "LAB" `
  -ForestMode "WinThreshold" `
  -DomainMode "WinThreshold" `
  -InstallDns:$true `
  -SafeModeAdministratorPassword (ConvertTo-SecureString "***" -AsPlainText -Force) `
  -Force:$true
```

![Promotion du DC réussie](01-dc-promotion-success.png)

## Vérification

```powershell
Get-ADDomain | Select-Object DNSRoot, NetBIOSName, DomainMode, InfrastructureMaster
```

Le domaine répond : `DNSRoot = lab.local`, `NetBIOSName = LAB`, master = `DC01.lab.local`.

![Get-ADDomain](02-get-addomain-lab-local.png)

> ✅ **Snapshot « AD sain »** pris ici, avant toute injection de vulnérabilité — base de la méthode attaque → remédiation → rejeu.
