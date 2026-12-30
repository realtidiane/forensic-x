// Contrôle visuel : chaque écran, dans les deux thèmes et trois tailles, avec les données d'une plateforme d'essai.
// Échoue sur un débordement, une erreur de page, une ressource refusée, une animation rejouée par une
// actualisation ou encore active quand la personne réduit les animations.
// Les sessions viennent de parcours.mjs (FORENSICX_ESSAI_SESSIONS). Jamais sur une plateforme qui a de vraies affaires.
//   FORENSICX_ESSAI_SESSIONS=/tmp/s FORENSICX_ESSAI_IMAGES=/tmp/i node visuel.mjs [écran…]
// FORENSICX_ESSAI_MOT_DE_PASSE : celui de parcours.mjs, pour ouvrir les pages du code.
// FORENSICX_ESSAI_AXE : chemin de axe.min.js, pour contrôler aussi l'accessibilité.
import assert from "node:assert/strict";
import { existsSync, mkdirSync, readFileSync } from "node:fs";
import { createRequire } from "node:module";

const { chromium } = createRequire(import.meta.url)("playwright");
const URL_SITE = process.env.FORENSICX_URL ?? "https://localhost:8443";
const SESSIONS = process.env.FORENSICX_ESSAI_SESSIONS;
const IMAGES = process.env.FORENSICX_ESSAI_IMAGES ?? "/tmp/forensicx-visuel";
const MOT_DE_PASSE = process.env.FORENSICX_ESSAI_MOT_DE_PASSE;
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
  "affaire-documents": ["fatou", "/documents"],
  "affaire-journal": ["fatou", "/journal"],
  "affaire-acces": ["fatou", "/acces"],
  nouvelle: ["awa", "nouvelle"],
  controle: ["moussa", "controle"],
  "mon-compte": ["fatou", "mon-compte"],
  administration: ["chef", ""],
  "administration-mon-compte": ["chef", "mon-compte"],
  "administration-comptes": ["chef", "comptes"],
  "administration-nouveau": ["chef", "nouveau-compte"],
  "administration-sessions": ["chef", "sessions"],
  "administration-journal": ["chef", "journal"],
};
/** Les pages de connexion qui suivent la première, et ce qui prouve que chacune est là. */
const CONNEXIONS = {
  "connexion-refusee": async (page) => {
    // Un nom inconnu : la page est la même, et aucun vrai compte ne compte un échec.
    await entrer(page, "inconnu", "mauvais");
    await page.locator("#input-error-username, #input-error").first().waitFor();
  },
  "connexion-code": async (page) => {
    await entrer(page, "fatou", MOT_DE_PASSE);
    await page.locator("#otp").waitFor();
  },
  "connexion-code-refuse": async (page) => {
    await CONNEXIONS["connexion-code"](page);
    await page.fill("#otp", "000000");
    await page.click("[type=submit]");
    await page.locator("#input-error-otp, #input-error-otp-code").first().waitFor();
  },
};
const demandes = process.argv.slice(2);
const inconnus = demandes.filter((d) => !(d in ECRANS || d in CONNEXIONS));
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

async function entrer(page, nom, motDePasse) {
  await page.goto(URL_SITE);
  await page.fill("#username", nom);
  await page.fill("#password", motDePasse);
  await page.click("[type=submit]");
}

/** Contrôle la page telle qu'elle est, puis la photographie. */
async function controler(page, nom, taille, theme) {
  const signaler = (d) => defauts.push(`${nom}, ${taille}, ${theme} : ${d}`);
  const trop = await page.evaluate(() => document.documentElement.scrollWidth - innerWidth);
  if (trop > 0) signaler(`déborde de ${trop} px`);
  if (AXE) {
    // Le navigateur exécute ce texte par son protocole : la règle de sécurité de la page n'est pas touchée.
    await page.evaluate(AXE);
    const { violations } = await page.evaluate(() => globalThis.axe.run(document, { resultTypes: ["violations"] }));
    // Keycloak affiche l'identifiant déjà saisi dans un champ en lecture seule, sans étiquette reliée. Ses pages ne
    // sont pas recopiées ici : ce seul défaut lui appartient, sur ce seul champ.
    const deKeycloak = (v) => v.id === "label" && v.nodes.every((n) => n.target.join() === "#kc-attempted-username");
    for (const v of violations.filter((v) => !deKeycloak(v))) signaler(`${v.id} : ${v.nodes.slice(0, 2).map((n) => n.target.join(" ")).join(" | ")}`);
  }
  page.erreurs.splice(0).forEach(signaler);
  await page.screenshot({ path: `${IMAGES}/${nom}-${taille}-${theme}.png` });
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
let total = cas.length;
await Promise.all(
  Array.from({ length: 4 }, async () => {
    for (let c = cas.shift(); c; c = cas.shift()) {
      const { nom, e: [compte, adresse], taille, theme } = c;
      const { contexte, page } = await ouvrir(compte, { taille, theme });
      try {
        await aller(page, compte, adresseDe(adresse));
        await page.waitForTimeout(1800);
        await controler(page, nom, taille, theme);
      } catch (e) {
        defauts.push(`${nom}, ${taille}, ${theme} : ${e.message.split("\n")[0]}`);
      }
      await contexte.close();
    }
  }),
);

// Les autres pages de connexion : chacune s'ouvre une fois, puis change de taille et de thème sur place. Un code
// refusé compte comme un échec du compte, et cinq le bloquent.
await Promise.all(
  Object.entries(CONNEXIONS)
    .filter(([nom]) => demandes.length === 0 || demandes.includes(nom))
    .map(async ([nom, atteindre]) => {
      if (!MOT_DE_PASSE && nom !== "connexion-refusee")
        return void defauts.push(`${nom} : non contrôlée, FORENSICX_ESSAI_MOT_DE_PASSE manque`);
      const { contexte, page } = await ouvrir(null);
      try {
        await atteindre(page);
        for (const [taille, [width, height]] of Object.entries(TAILLES))
          for (const theme of THEMES) {
            await page.setViewportSize({ width, height });
            await page.emulateMedia({ colorScheme: theme === "jour" ? "light" : "dark" });
            await page.waitForTimeout(1800);
            await controler(page, nom, taille, theme);
            total++;
          }
      } catch (e) {
        defauts.push(`${nom} : ${e.message.split("\n")[0]}`);
      }
      await contexte.close();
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
