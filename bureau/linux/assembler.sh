#!/bin/bash
# Assemble le paquet Debian et Ubuntu, depuis bureau/ : linux/assembler.sh SORTIE [PLATEFORME], où PLATEFORME remplace la
# vraie plateforme par une fausse et donne la version d'essai (README.md, « Essais »).
set -euo pipefail
sortie=$1 essai=${2:-}
version=$(sed -n 's:.*<Version>\(.*\)</Version>.*:\1:p' ForensicX.csproj)
nom=forensicx${essai:+-essai} titre=FORENSIC-X${essai:+-essai}
racine=$sortie/$nom app=$sortie/$nom/opt/$titre
rm -rf "$racine"; mkdir -p "$racine"/{DEBIAN,opt,usr/bin,usr/share/applications,usr/share/icons/hicolor/scalable/apps,usr/share/doc/$nom}

(cd linux && npm ci --no-audit --no-fund --ignore-scripts && node node_modules/electron/install.js)
cp -r linux/node_modules/electron/dist "$app"
mv "$app/electron" "$app/$nom"
rm "$app/resources/default_app.asar"
contenu=$app/resources/app
mkdir -p "$contenu/page"
cp -r linux/fenetre "$contenu/"
connexion=../deploiement/comptes/theme/forensicx/login/resources
cp page/* "$connexion"/fonts/* "$connexion"/img/*.svg "$contenu/page/"
cp linux/icone.png "$contenu/"
adresse=https://localhost:$([ -n "$essai" ] && echo 18443 || echo 8443)
printf '{"name":"%s","productName":"%s","version":"%s","main":"fenetre/principal.js","adresse":"%s"}\n' \
    "$nom" "$titre" "$version" "$adresse" > "$contenu/package.json"
dotnet publish -c Release -r linux-x64 -o "$contenu/coeur" ${essai:+-p:Essai=true} "-p:Version=$version" linux/Coeur.csproj
paquet/plateforme.sh "$contenu/coeur/plateforme" "$essai"

sed "s/@NOM@/$nom/g; s/@TITRE@/$titre/g" linux/deb/forensicx.desktop > "$racine/usr/share/applications/$nom.desktop"
sed "s/@NOM@/$nom/g; s/@TITRE@/$titre/g" linux/deb/apparmor > "$app/resources/apparmor"
sed "s/^VOLUME=.*/VOLUME=forensicx${essai:+-bureau-essai}-installation/; s/@NOM@/$nom/g; s/@TITRE@/$titre/g" \
    linux/deb/forensicx > "$racine/usr/bin/$nom"
for f in postinst prerm; do sed "s/@NOM@/$nom/g; s/@TITRE@/$titre/g" linux/deb/$f > "$racine/DEBIAN/$f"; done
cp icone.svg "$racine/usr/share/icons/hicolor/scalable/apps/$nom.svg"
cp "$app/LICENSE" "$racine/usr/share/doc/$nom/copyright"
chmod -R u=rwX,go=rX "$racine"
chmod 755 "$racine"/DEBIAN/p* "$racine/usr/bin/$nom" "$app/$nom" "$contenu/coeur/coeur"
sed "s/@NOM@/$nom/; s/@VERSION@/$version/; s/@TAILLE@/$(du -sk "$racine" | cut -f1)/" linux/deb/control > "$racine/DEBIAN/control"
dpkg-deb --root-owner-group -Zxz --build "$racine" "$sortie/$titre-$version-linux-amd64.deb"
