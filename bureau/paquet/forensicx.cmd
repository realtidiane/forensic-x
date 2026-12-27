@echo off
rem Les commandes de gerer.py et sauvegarde.py, pour une plateforme installee par l'application. Voir README.md.
setlocal
set VOLUME=forensicx-installation
for /f "delims=" %%i in ('docker volume inspect -f "{{.Mountpoint}}" %VOLUME%') do set BASE=%%i
if not defined BASE exit /b 1
set LANCER=docker run --rm -it -v /var/run/docker.sock:/var/run/docker.sock -v %VOLUME%:%BASE% -e FORENSICX_BASE=%BASE%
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
%LANCER% -v "%~f3:/support" %VOLUME%-outil sauvegarde %2 /support %4 %5 %6
