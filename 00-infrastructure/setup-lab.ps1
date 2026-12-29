<#
.SYNOPSIS
    Lab AD Purple Team : mise en vulnérabilité et instrumentation du contrôleur de domaine.

.DESCRIPTION
    Rejoue les phases 2 et 3 de 00-infrastructure/README.md sur un contrôleur de domaine
    fraîchement promu (forêt lab.local, instantané « AD sain ») :
      - Vulnerable-AD sur un commit figé ;
      - compte de service kerberoastable svc_mssql ;
      - Sysmon avec la configuration SwiftOnSecurity sur un commit figé ;
      - audit avancé (sous-catégories ciblées par GUID) ;
      - journalisation des requêtes LDAP (événement 1644) ;
      - collecte Sysmon et Directory Service par l'agent Wazuh, s'il est installé.

    À exécuter en administrateur du domaine, sur DC01, dans un environnement isolé.
    Chaque étape peut être ignorée avec le paramètre -Skip.

.EXAMPLE
    .\setup-lab.ps1 -Domain lab.local
    .\setup-lab.ps1 -Skip VulnAD,Sysmon
#>
[CmdletBinding()]
param(
    [string]   $Domain = 'lab.local',
    [string]   $ToolsDir = 'C:\Tools',
    [ValidateSet('VulnAD','Kerberoast','Sysmon','Audit','LdapLogging','WazuhAgent')]
    [string[]] $Skip = @()
)

$ErrorActionPreference = 'Stop'
$VulnAdCommit = 'fba130ecd416cbb8bad8b7da5a97717d45504025'   # safebuffer/vulnerable-AD, 20/10/2022
$SysmonCommit = '1836897f12fbd6a0a473665ef6abc34a6b497e31'   # SwiftOnSecurity/sysmon-config, 16/10/2021

function Step($name, [scriptblock]$action) {
    if ($Skip -contains $name) { Write-Host "[-] $name ignoré" -ForegroundColor DarkGray; return }
    Write-Host "[*] $name" -ForegroundColor Cyan
    & $action
    Write-Host "[+] $name terminé" -ForegroundColor Green
}

New-Item -ItemType Directory -Path $ToolsDir -Force | Out-Null
Import-Module ActiveDirectory

# --- Phase 2 : mise en vulnérabilité ------------------------------------------------------

Step 'VulnAD' {
    $script = Join-Path $ToolsDir 'vulnad.ps1'
    Invoke-WebRequest "https://raw.githubusercontent.com/safebuffer/vulnerable-AD/$VulnAdCommit/vulnad.ps1" -OutFile $script -UseBasicParsing
    . $script
    Invoke-VulnAD -DomainName $Domain
}

Step 'Kerberoast' {
    if (Get-ADUser -Filter "SamAccountName -eq 'svc_mssql'") {
        Write-Host '    svc_mssql existe déjà'
    } else {
        $secret = Read-Host 'Mot de passe faible de svc_mssql (scénario Kerberoasting)' -AsSecureString
        New-ADUser -Name 'svc_mssql' -SamAccountName 'svc_mssql' -UserPrincipalName "svc_mssql@$Domain" `
            -AccountPassword $secret -Enabled $true -PasswordNeverExpires $true `
            -ServicePrincipalNames "MSSQL/dc01.$Domain`:1433"
    }
}

# --- Phase 3 : instrumentation ------------------------------------------------------------

Step 'Sysmon' {
    $zip = Join-Path $ToolsDir 'Sysmon.zip'; $dir = Join-Path $ToolsDir 'Sysmon'
    Invoke-WebRequest 'https://download.sysinternals.com/files/Sysmon.zip' -OutFile $zip -UseBasicParsing
    Expand-Archive $zip -DestinationPath $dir -Force
    $config = Join-Path $dir 'sysmonconfig.xml'
    Invoke-WebRequest "https://raw.githubusercontent.com/SwiftOnSecurity/sysmon-config/$SysmonCommit/sysmonconfig-export.xml" -OutFile $config -UseBasicParsing
    if (Get-Service Sysmon64 -ErrorAction SilentlyContinue) {
        & (Join-Path $dir 'Sysmon64.exe') -c $config
    } else {
        & (Join-Path $dir 'Sysmon64.exe') -accepteula -i $config
    }
}

Step 'Audit' {
    # Kerberos AS / TGS, validation des identifiants, ouverture et fermeture de session,
    # accès et modification du service d'annuaire, gestion des groupes de sécurité
    $guids = '0CCE9242','0CCE9240','0CCE923F','0CCE9215','0CCE9216','0CCE923B','0CCE923C','0CCE9237'
    foreach ($g in $guids) {
        auditpol /set /subcategory:"{$g-69AE-11D9-BED3-505054503030}" /success:enable /failure:enable | Out-Null
    }
    auditpol /get /subcategory:(($guids | %{ "{$_-69AE-11D9-BED3-505054503030}" }) -join ',')
}

Step 'LdapLogging' {
    # Événement 1644 pour toutes les requêtes LDAP : adapté au lab uniquement
    $k = 'HKLM:\SYSTEM\CurrentControlSet\Services\NTDS'
    Set-ItemProperty "$k\Diagnostics" -Name '15 Field Engineering' -Value 5
    foreach ($n in 'Expensive Search Results Threshold','Inefficient Search Results Threshold','Search Time Threshold (msecs)') {
        New-ItemProperty "$k\Parameters" -Name $n -Value 1 -PropertyType DWord -Force | Out-Null
    }
}

Step 'WazuhAgent' {
    $conf = 'C:\Program Files (x86)\ossec-agent\ossec.conf'
    if (-not (Test-Path $conf)) { Write-Warning 'Agent Wazuh absent : étape ignorée'; return }
    $content = Get-Content $conf -Raw
    $missing = 'Microsoft-Windows-Sysmon/Operational','Directory Service' | ? { $content -notmatch [regex]::Escape("<location>$_</location>") }
    if ($missing) {
        $blocks = $missing | %{ "  <localfile>`n    <location>$_</location>`n    <log_format>eventchannel</log_format>`n  </localfile>" }
        Add-Content $conf "`n<ossec_config>`n$($blocks -join "`n")`n</ossec_config>"
        Restart-Service WazuhSvc
    }
    Write-Host "    journaux ajoutés : $(if ($missing) { $missing -join ', ' } else { 'aucun (déjà présents)' })"
}

Write-Host "`nPrendre un instantané « AD vulnérable » avant la première attaque." -ForegroundColor Yellow
