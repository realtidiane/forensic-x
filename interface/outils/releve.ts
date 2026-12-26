/** Dessine le relevé de la page de connexion : l'empreinte SHA-256 de « FORENSIC-X », par la fonction qui
 * dessine celles des preuves (src/empreinte.ts), et les lignes qui partent de ses points caractéristiques.
 *
 * À relancer si ce dessin change :  node outils/releve.ts
 * puis changer le numéro des fichiers, que le navigateur garde 30 jours (theme.properties). */
import { createHash } from "node:crypto";
import { writeFileSync } from "node:fs";
import { dessiner } from "../src/empreinte.ts";

const NUMERO = 4;
const L = 1600;
const H = 1000;
const ECHELLE = 4.75;
const X = 575 - 100 * ECHELLE;
const Y = 500 - 100 * ECHELLE;
const dossier = new URL("../../deploiement/comptes/theme/forensicx/login/resources/img/", import.meta.url);

const { fond, marques, minuties } = dessiner(createHash("sha256").update("FORENSIC-X").digest("hex"), 2);
const trace = (d: string[]) => `<path d="${d.join("")}"/>`;

// Une ligne par point relevé sur le flanc droit, sans deux lignes à la même hauteur.
const points = minuties.map((m) => ({ x: X + m.x * ECHELLE, y: Y + m.y * ECHELLE }));
const depart = points.filter((p) => p.x > 560).sort((a, b) => a.y - b.y);
const lignes = depart.map((p, i) => {
  const y = 300 + ((i + 0.5) * 400) / depart.length;
  const coude = 1010 + Math.abs(i - (depart.length - 1) / 2) * 26;
  const pente = Math.abs(y - p.y);
  return `M${p.x.toFixed(1)} ${p.y.toFixed(1)}H${(coude - pente).toFixed(1)}L${coude.toFixed(1)} ${y.toFixed(1)}H${L}`;
});
const anneaux = points.map((p) => `<circle cx="${p.x.toFixed(1)}" cy="${p.y.toFixed(1)}" r="9"/>`).join("");
const noyaux = points.map((p) => `<circle cx="${p.x.toFixed(1)}" cy="${p.y.toFixed(1)}" r="2.6"/>`).join("");

const page = (contenu: string) =>
  `<svg xmlns="http://www.w3.org/2000/svg" width="${L}" height="${H}" viewBox="0 0 ${L} ${H}" fill="none" stroke-linecap="round" stroke-linejoin="round">${contenu}</svg>\n`;
const empreinte = (contenu: string) => `<g transform="translate(${X} ${Y}) scale(${ECHELLE})">${contenu}</g>`;

// La nuit, la poudre fluoresce sous la lampe ; le jour, elle est noire sur une fiche blanche.
const themes = {
  nuit: { pale: "#c98a3e", force: 0.2, marque: "#e59c42", opaque: 0.78, vive: "#ffd08a", point: "#fff1d8", ligne: "#c98a3e" },
  jour: { pale: "#1d2a36", force: 0.13, marque: "#1b2732", opaque: 0.6, vive: "#05090c", point: "#8a4f00", ligne: "#1d2a36" },
};
for (const [nom, t] of Object.entries(themes)) {
  writeFileSync(
    new URL(`releve-${nom}-${NUMERO}.svg`, dossier),
    page(
      empreinte(
        `<g stroke="${t.pale}" stroke-opacity="${t.force}" stroke-width="0.7">${trace(fond)}</g>` +
          `<g stroke="${t.marque}" stroke-opacity="${t.opaque}" stroke-width="1.15">${trace(marques)}</g>`,
      ) + `<g stroke="${t.ligne}" stroke-opacity="0.3" stroke-width="1.2">${trace(lignes)}</g>`,
    ),
  );
  writeFileSync(
    new URL(`lueur-${nom}-${NUMERO}.svg`, dossier),
    page(
      empreinte(`<g stroke="${t.vive}" stroke-width="1.2">${trace(marques)}</g>`) +
        `<g stroke="${t.vive}" stroke-width="1.8">${trace(lignes)}</g>` +
        `<g stroke="${t.point}" stroke-width="1.8">${anneaux}</g><g fill="${t.point}">${noyaux}</g>`,
    ),
  );
}
