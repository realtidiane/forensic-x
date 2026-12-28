@echo off
rem Les commandes de gerer.py et sauvegarde.py, pour une plateforme installee par l'application. Voir README.md.
setlocal
set VOLUME=forensicx-installation
set DOCKER=docker
reg query HKCU\Software\Microsoft\Windows\CurrentVersion\Lxss /s /v DistributionName 2>nul | findstr /e /c:" FORENSIC-X" >nul && set LINUX=wsl -d FORENSIC-X -u root --cd / --exec
if defined LINUX set DOCKER=%LINUX% docker
for /f "delims=" %%i in ('%DOCKER% volume inspect -f "{{.Mountpoint}}" %VOLUME%') do set BASE=%%i
if not defined BASE echo Ouvrez FORENSIC-X, puis recommencez.& exit /b 1
set LANCER=%DOCKER% run --rm -it -v /var/run/docker.sock:/var/run/docker.sock -v %VOLUME%:%BASE% -e FORENSICX_BASE=%BASE%
if /i "%~1"=="gerer" goto gerer
if /i "%~1"=="symboles" goto gerer
if /i "%~1"=="sauvegarde" if not "%~3"=="" goto sauvegarde
echo forensicx gerer COMMANDE...
echo forensicx symboles
echo forensicx sauvegarde creer DOSSIER [--complet]
echo forensicx sauvegarde restaurer DOSSIER
exit /b 2
:gerer
%LANCER% %VOLUME%-outil %*
exit /b
:sauvegarde
set SUPPORT=%~f3
if not defined LINUX goto copier
set SUPPORT=
for /f "delims=" %%i in ('%LINUX% forensicx-moteur chemin "%~f3"') do set SUPPORT=%%i
if not defined SUPPORT exit /b 1
:copier
%LANCER% -v "%SUPPORT%:/support" %VOLUME%-outil sauvegarde %2 /support %4 %5 %6
