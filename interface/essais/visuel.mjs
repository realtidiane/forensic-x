// Contrôle visuel : chaque écran, dans les deux thèmes et trois tailles, avec les données d'une plateforme d'essai.
// Échoue sur un débordement, une erreur de page, une ressource refusée, une animation rejouée par une
// actualisation ou encore active quand la personne réduit les animations.
// Les sessions viennent de parcours.mjs (FORENSICX_ESSAI_SESSIONS). Jamais sur une plateforme qui a de vraies affaires.
//   FORENSICX_ESSAI_SESSIONS=/tmp/s FORENSICX_ESSAI_IMAGES=/tmp/i node visuel.mjs [écran…]
// FORENSICX_ESSAI_AXE : chemin de axe.min.js, pour contrôler aussi l'accessibilité.
import assert from "node:assert/strict";
import { existsSync, mkdirSync, readFileSync } from "node:fs";
import { createRequire } from "node:module";

const { chromium } = createRequire(import.meta.url)("playwright");
const URL_SITE = process.env.FORENSICX_URL ?? "https://localhost:8443";
const SESSIONS = process.env.FORENSICX_ESSAI_SESSIONS;
const IMAGES = process.env.FORENSICX_ESSAI_IMAGES ?? "/tmp/forensicx-visuel";
const AXE = process.env.FORENSICX_ESSAI_AXE && readFileSync(process.env.FORENSICX_ESSAI_AXE, "utf8");
assert(SESSIONS, "FORENSICX_ESSAI_SESSIONS est requis");
mkdirSync(IMAGES, { recursive: true });

const TAILLES = { large: [1920, 1080], moyen: [1364, 600], telephone: [390, 844] };
const THEMES = ["nuit", "jour"];
/** nom : [compte, adresse]. Une adresse qui commence par « / » est un écran de l'affaire d'essai. */
const ECRANS = {
  connexion: [null, ""],
  bord: ["fatou", ""],
  affaires: ["fatou", "affaires"],
  coffre: ["fatou", "preuves"],
  analyses: ["fatou", "analyses"],
  "affaire-preuves": ["fatou", "/preuves"],
  "affaire-verifier": ["fatou", "/comprendre"],
  "affaire-dates": ["fatou", "/comprendre/dates"],
  "affaire-par-preuve": ["fatou", "/comprendre/preuve"],
  "affaire-liens": ["fatou", "/comprendre/liens"],
  "affaire-rapport": ["fatou", "/rapport"],
  "affaire-synthese": ["fatou", "/synthese"],
  "affaire-analyses": ["fatou", "/analyses"],
  "affaire-recherche": ["fatou", "/recherche"],
  "affaire-pistes": ["fatou", "/pistes"],
  "affaire-tous-les-liens": ["fatou", "/liens"],
  "affaire-chronologie": ["fatou", "/chronologie"],
  "affaire-memoire": ["fatou", "/memoire"],
  "affaire-disque": ["fatou", "/disque"],
  "affaire-journal": ["fatou", "/journal"],
  "affaire-acces": ["fatou", "/acces"],
  nouvelle: ["awa", "nouvelle"],
  controle: ["moussa", "controle"],
  administration: ["chef", ""],
  "administration-comptes": ["chef", "comptes"],
  "administration-nouveau": ["chef", "nouveau-compte"],
  "administration-sessions": ["chef", "sessions"],
  "administration-journal": ["chef", "journal"],
};
const demandes = process.argv.slice(2);
const inconnus = demandes.filter((d) => !(d in ECRANS));
assert(inconnus.length === 0, `Écrans inconnus : ${inconnus.join(", ")}`);

const navigateur = await chromium.launch();
const defauts = [];

async function ouvrir(compte, { taille = "moyen", theme = "nuit", reduit = false } = {}) {
  const [width, height] = TAILLES[taille];
  const session = compte && `${SESSIONS}/${compte}.json`;
  assert(!session || existsSync(session), `Session absente : ${session}`);
  const contexte = await navigateur.newContext({
    ignoreHTTPSErrors: true,
    locale: "fr-FR",
    viewport: { width, height },
    colorScheme: theme === "jour" ? "light" : "dark",
    reducedMotion: reduit ? "reduce" : "no-preference",
    ...(session && { storageState: session }),
  });
  await contexte.addInitScript((t) => localStorage.setItem("forensicx-theme", t), theme);
  const page = await contexte.newPage();
  page.erreurs = [];
  page.on("pageerror", (e) => page.erreurs.push(e.message));
  page.on("console", (m) => m.type() === "error" && page.erreurs.push(m.text()));
  return { contexte, page };
}

async function aller(page, compte, adresse) {
  await page.goto(`${URL_SITE}/#${adresse}`);
  await page.locator(compte ? "main > *" : "#username").first().waitFor();
  await page.waitForLoadState("networkidle").catch(() => undefined);
}

// L'affaire d'essai : la première que le menu montre.
const { contexte: depart, page: accueil } = await ouvrir("fatou");
await aller(accueil, "fatou", "");
const recente = accueil.getByRole("navigation", { name: "Affaires récentes" }).getByRole("link").first();
const affaire = (await recente.getAttribute("href")).slice(1).split("/")[0];
await depart.close();
const adresseDe = (a) => (a.startsWith("/") ? affaire + a : a);

const cas = Object.entries(ECRANS)
  .filter(([nom]) => demandes.length === 0 || demandes.includes(nom))
  .flatMap(([nom, e]) => Object.keys(TAILLES).flatMap((taille) => THEMES.map((theme) => ({ nom, e, taille, theme }))));
const total = cas.length;
await Promise.all(
  Array.from({ length: 4 }, async () => {
    for (let c = cas.shift(); c; c = cas.shift()) {
      const { nom, e: [compte, adresse], taille, theme } = c;
      const { contexte, page } = await ouvrir(compte, { taille, theme });
      const signaler = (d) => defauts.push(`${nom}, ${taille}, ${theme} : ${d}`);
      try {
        await aller(page, compte, adresseDe(adresse));
        await page.waitForTimeout(1800);
        const trop = await page.evaluate(() => document.documentElement.scrollWidth - innerWidth);
        if (trop > 0) signaler(`déborde de ${trop} px`);
        if (AXE) {
          // Le navigateur exécute ce texte par son protocole : la règle de sécurité de la page n'est pas touchée.
          await page.evaluate(AXE);
          const { violations } = await page.evaluate(() => globalThis.axe.run(document, { resultTypes: ["violations"] }));
          for (const v of violations) signaler(`${v.id} : ${v.nodes.slice(0, 2).map((n) => n.target.join(" ")).join(" | ")}`);
        }
        page.erreurs.forEach(signaler);
        await page.screenshot({ path: `${IMAGES}/${nom}-${taille}-${theme}.png` });
      } catch (e) {
        signaler(e.message.split("\n")[0]);
      }
      await contexte.close();
    }
  }),
);

// Mouvement : rien ne se rejoue quand les données reviennent, et tout se tait quand la personne le demande.
for (const [compte, adresse] of [["fatou", ""], ["fatou", "/comprendre"], ["fatou", "/preuves"], ["chef", ""]]) {
  const calme = await ouvrir(compte);
  await aller(calme.page, compte, adresseDe(adresse));
  await calme.page.waitForTimeout(3000);
  await calme.page.evaluate(() => {
    globalThis.rejouees = [];
    document.addEventListener("animationstart", (e) => globalThis.rejouees.push(e.animationName), true);
  });
  await calme.page.waitForTimeout(16_000);
  const rejouees = await calme.page.evaluate(() => globalThis.rejouees);
  if (rejouees.length) defauts.push(`${compte} ${adresse} : une actualisation rejoue ${[...new Set(rejouees)].join(", ")}`);
  await calme.contexte.close();
  const reduit = await ouvrir(compte, { reduit: true });
  await aller(reduit.page, compte, adresseDe(adresse));
  const actives = await reduit.page.evaluate(() => document.getAnimations().length);
  if (actives) defauts.push(`${compte} ${adresse} : ${actives} animations malgré la réduction demandée`);
  await reduit.contexte.close();
}
await navigateur.close();
console.log(`${total} captures dans ${IMAGES}.`);
if (defauts.length) {
  console.error(defauts.join("\n"));
  process.exit(1);
}
console.log("Aucun défaut relevé. Regardez maintenant les captures : ce contrôle ne juge pas la beauté.");
