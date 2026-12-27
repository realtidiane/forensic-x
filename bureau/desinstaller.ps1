# Retire la fenêtre FORENSIC-X. La plateforme, ses affaires et ses preuves restent dans Docker, intactes.
$ErrorActionPreference = 'Stop'
if (Get-Process -Name 'FORENSIC-X' -ErrorAction SilentlyContinue) {
    throw 'FORENSIC-X est ouvert. Fermez sa fenêtre, puis recommencez.'
}
foreach ($dossier in 'Desktop', 'Programs') {
    Remove-Item (Join-Path ([Environment]::GetFolderPath($dossier)) 'FORENSIC-X.lnk') -ErrorAction SilentlyContinue
}
Remove-Item 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\FORENSIC-X' -Recurse -ErrorAction SilentlyContinue
# Session, appareil de confiance et place de la fenêtre.
Remove-Item (Join-Path $env:LOCALAPPDATA 'FORENSIC-X') -Recurse -Force -ErrorAction SilentlyContinue
Remove-Item (Join-Path $env:LOCALAPPDATA 'Programs\FORENSIC-X') -Recurse -Force
Write-Output 'La fenêtre FORENSIC-X est retirée. La plateforme reste dans Docker.'
