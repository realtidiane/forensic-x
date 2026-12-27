# Application de bureau

Une fenêtre Windows pour la plateforme déjà installée sur ce PC. Un double-clic lance Docker Desktop s'il est
fermé, attend que FORENSIC-X réponde, puis l'affiche. Le moteur, l'interface, les comptes et les preuves ne changent
pas : <https://localhost:8443> marche toujours dans un navigateur.

Il faut Windows 10 ou 11 et la plateforme installée dans Docker Desktop
([installation](../deploiement/README.md)). Rien d'autre : .NET Framework 4.8 et WebView2 sont livrés avec Windows 11.
L'application n'a pas besoin d'Internet.

## Construire et installer

Dans le terminal Ubuntu de WSL, à la racine du dépôt. Internet ne sert qu'à cette étape.

```bash
docker build -f bureau/Dockerfile -o bureau/sortie .
```

Copiez `bureau/sortie` dans un dossier de Windows, puis dans PowerShell, depuis ce dossier :

```powershell
powershell -ExecutionPolicy Bypass -File .\installer.ps1
```

L'icône est sur le Bureau et dans le menu Démarrer. La même commande installe une nouvelle version. Pour la retirer :
Paramètres > Applications, ou `desinstaller.ps1`. La plateforme reste en place.

## Ce qu'il faut savoir

- **Fermer la fenêtre n'arrête rien.** Les analyses en cours continuent dans Docker. Si un dépôt de preuve est en
  cours, la fenêtre prévient avant de se fermer, car l'envoi serait interrompu.
- **Une plateforme arrêtée exprès n'est pas relancée seule.** Une sauvegarde de migration laisse l'ancien serveur
  arrêté : le relancer sans le vouloir donnerait deux registres différents. La fenêtre demande d'abord.
- **C'est un nouvel appareil pour la connexion.** La première fois, le code du téléphone est demandé ; cochez
  « Faire confiance à cet appareil » pour ne plus le taper. La session n'est pas partagée avec le navigateur.
- **Pas d'avertissement de certificat.** La fenêtre lit dans Docker le certificat public de la passerelle et n'accepte
  que lui. Un autre programme qui prendrait la même adresse est refusé. Rien n'est ajouté aux certificats de Windows.
- **Rien ne part chez Microsoft depuis la fenêtre** par SmartScreen ni par les rapports de panne : les deux sont
  coupés, car ils pourraient contenir l'empreinte d'un fichier exporté ou un nom d'affaire. L'antivirus de Windows garde
  ses propres réglages.
- **Le programme n'est pas signé.** Construit sur le PC, il s'ouvre sans avertissement. Téléchargé d'ailleurs, Windows
  le signalerait.

La session, l'appareil de confiance et la place de la fenêtre sont dans `%LOCALAPPDATA%\FORENSIC-X`.

## Essais

```bash
cd bureau/essais
dotnet run                                       # démarrage, arrêts et certificats, avec un vrai Docker
dotnet build -c Release ../ForensicX.csproj && node ecrans.mjs ../bin/Release/net48 /tmp   # écran de démarrage
```

La fenêtre elle-même ne s'essaie que sous Windows : ouverture à froid et à chaud, connexion, téléchargement d'un
export, fermeture pendant un dépôt, second double-clic, Docker fermé pendant l'utilisation.
