# Installe la fenêtre FORENSIC-X pour la personne connectée, sans droits d'administrateur.
# Ne touche ni à la plateforme, ni à Docker, ni aux preuves.
$ErrorActionPreference = 'Stop'
$cible = Join-Path $env:LOCALAPPDATA 'Programs\FORENSIC-X'
$programme = Join-Path $cible 'FORENSIC-X.exe'

if (-not (Test-Path (Join-Path $PSScriptRoot 'FORENSIC-X.exe'))) {
    throw "FORENSIC-X.exe n'est pas à côté de ce script. Construisez d'abord l'application (README.md)."
}
if (Get-Process -Name 'FORENSIC-X' -ErrorAction SilentlyContinue) {
    throw 'FORENSIC-X est ouvert. Fermez sa fenêtre, puis relancez cette installation.'
}

if (Test-Path $cible) { Remove-Item $cible -Recurse -Force }
New-Item $cible -ItemType Directory -Force | Out-Null
Copy-Item (Join-Path $PSScriptRoot '*') $cible -Recurse

$shell = New-Object -ComObject WScript.Shell
foreach ($dossier in 'Desktop', 'Programs') {
    $lien = $shell.CreateShortcut((Join-Path ([Environment]::GetFolderPath($dossier)) 'FORENSIC-X.lnk'))
    $lien.TargetPath = $programme
    $lien.WorkingDirectory = $cible
    $lien.Description = 'Ouvrir FORENSIC-X'
    $lien.Save()
}

$cle = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\FORENSIC-X'
New-Item $cle -Force | Out-Null
$desinstaller = Join-Path $cible 'desinstaller.ps1'
Set-ItemProperty $cle DisplayName 'FORENSIC-X'
Set-ItemProperty $cle DisplayVersion (Get-Item $programme).VersionInfo.ProductVersion
Set-ItemProperty $cle DisplayIcon $programme
Set-ItemProperty $cle InstallLocation $cible
Set-ItemProperty $cle UninstallString "powershell.exe -NoProfile -ExecutionPolicy Bypass -File `"$desinstaller`""
Set-ItemProperty $cle NoModify 1 -Type DWord
Set-ItemProperty $cle NoRepair 1 -Type DWord

Write-Output "Installé dans $cible, avec une icône sur le Bureau et dans le menu Démarrer."
