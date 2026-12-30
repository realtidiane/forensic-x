// Parcours complet dans un vrai navigateur : premières connexions avec code à usage unique,
// ouverture d'une affaire, accès, dépôt, copie, journal. Données fictives seulement.
// Quatre comptes sans code enregistré sont nécessaires : awa (responsable), moussa (gardien),
// fatou (analyste) et chef (administrateur).
import assert from "node:assert/strict";
import { createHash, createHmac, randomBytes } from "node:crypto";
import { createReadStream, mkdirSync, readFileSync } from "node:fs";
import { createRequire } from "node:module";

const { chromium } = createRequire(import.meta.url)("playwright");
const URL_SITE = process.env.FORENSICX_URL ?? "https://localhost:8443";
const MOT_DE_PASSE = process.env.FORENSICX_ESSAI_MOT_DE_PASSE;
// Mots de passe provisoires donnés par gerer.py, en JSON : {"awa": "…"}
const PROVISOIRES = JSON.parse(process.env.FORENSICX_ESSAI_PROVISOIRES ?? "{}");
const IMAGES = process.env.FORENSICX_ESSAI_IMAGES;
// Garde les sessions ouvertes, pour que visuel.mjs parcoure les mêmes données. Comptes d'essai seulement.
const SESSIONS = process.env.FORENSICX_ESSAI_SESSIONS;
assert(MOT_DE_PASSE, "FORENSICX_ESSAI_MOT_DE_PASSE est requis");
for (const dossier of [IMAGES, SESSIONS]) if (dossier) mkdirSync(dossier, { recursive: true });

const reference = `ESSAI-${randomBytes(3).toString("hex")}`;
// FORENSICX_ESSAI_FICHIER : un gros fichier fictif, pour mesurer au lieu du petit par défaut.
const GROS = process.env.FORENSICX_ESSAI_FICHIER;
const contenu = randomBytes(3_000_000);
const calcul = createHash("sha256");
for await (const bloc of GROS ? createReadStream(GROS, { highWaterMark: 1 << 22 }) : [contenu])
  calcul.update(bloc);
const empreinte = calcul.digest("hex");
const fichier = GROS ?? {
  name: "poste-comptabilite.raw",
  mimeType: "application/octet-stream",
  buffer: contenu,
};
// Avec une vraie capture publique, l'analyse doit réussir ; un fichier au hasard doit être refusé.
const MEMOIRE = process.env.FORENSICX_ESSAI_MEMOIRE === "oui";
const JOURNAUX = process.env.FORENSICX_ESSAI_JOURNAUX;
// Capture d'une injection SQL, publiée par le projet Zeek pour ses tests.
const RESEAU = process.env.FORENSICX_ESSAI_RESEAU;
// FORENSICX_ESSAI_DISQUE : l'image publique 7-ntfs-undel.dd.
const DISQUE = process.env.FORENSICX_ESSAI_DISQUE;
// Volume NTFS avec deux journaux Windows, fabriqué par moteurs/sleuthkit/tests/disque_windows.sh.
const POSTE = process.env.FORENSICX_ESSAI_POSTE;
const debut = Date.now();
const etape = (nom) => console.log(`${((Date.now() - debut) / 1000).toFixed(1)} s : ${nom}`);

function codeUnique(secret, decalage = 0) {
  const compteur = Buffer.alloc(8);
  compteur.writeBigUInt64BE(BigInt(Math.floor(Date.now() / 30_000) + decalage));
  const h = createHmac("sha1", secret).update(compteur).digest();
  const p = h.at(-1) & 15;
  return String((h.readUInt32BE(p) & 0x7fffffff) % 1_000_000).padStart(6, "0");
}

const navigateur = await chromium.launch({
  args: process.env.FORENSICX_ESSAI_ARGS?.split(";") ?? [],
});

// Dix minutes pour déposer, relire et copier un gros fichier ; deux pour tout le reste.
let delai = GROS ? 600_000 : 20_000;

async function connecter(nom) {
  const contexte = await navigateur.newContext({
    ignoreHTTPSErrors: true,
    locale: "fr-FR",
    viewport: { width: 1280, height: 900 },
    deviceScaleFactor: 2,
  });
  const page = await contexte.newPage();
  page.setDefaultTimeout(delai);
  page.erreurs = [];
  page.on("pageerror", (e) => page.erreurs.push(e.message));
  // Sans Internet, une seule ressource extérieure bloquerait la page.
  page.on("request", (r) => {
    if (/^https?:/.test(r.url()) && new URL(r.url()).host !== new URL(URL_SITE).host)
      page.erreurs.push(`Requête vers l'extérieur : ${r.url()}`);
  });
  await page.goto(URL_SITE);
  await page.fill("#username", nom);
  await page.fill("#password", PROVISOIRES[nom] ?? MOT_DE_PASSE);
  await page.click("[type=submit]");
  // Un compte créé par gerer.py a un mot de passe provisoire, à remplacer aussitôt.
  const nouveau = page.locator("#password-new");
  const changer = async () => {
    await page.fill("#password-new", MOT_DE_PASSE);
    await page.fill("#password-confirm", MOT_DE_PASSE);
    await page.click("[type=submit]");
  };
  // Le mot de passe seul ne suffit pas : Keycloak impose d'enregistrer un code.
  const champ = page.locator("input[name=totpSecret]");
  await champ.or(nouveau).first().waitFor({ state: "attached" });
  if (await nouveau.count()) await changer();
  await champ.waitFor({ state: "attached" });
  await photo(page, `code-${nom}`);
  const secret = await champ.inputValue();
  await page.fill("#totp", codeUnique(secret));
  await page.click("[type=submit]");
  const arrivee = page.getByRole("button", { name: "Se déconnecter" });
  await arrivee.or(nouveau).first().waitFor();
  if (await nouveau.count()) await changer();
  await arrivee.waitFor();
  if (SESSIONS) await contexte.storageState({ path: `${SESSIONS}/${nom}.json` });
  return { page, secret };
}

async function photo(page, nom, entiere = true) {
  // Une page de connexion ou un écran qui dépasse à droite se voit seulement ici : visuel.mjs n'ouvre pas tout.
  const trop = await page.evaluate(() => document.documentElement.scrollWidth - innerWidth);
  if (!nom.startsWith("echec")) assert(trop <= 0, `${nom} déborde de ${trop} px`);
  if (IMAGES) await page.screenshot({ path: `${IMAGES}/${nom}.png`, fullPage: entiere, animations: "disabled" });
}

async function motif(page, bouton, texte) {
  await page.getByRole("dialog").getByLabel("Motif").fill(texte);
  await page.getByRole("dialog").getByRole("button", { name: bouton }).click();
}

/** Un écran de l'affaire ouverte : une étape de l'en-tête, ou une vue détaillée du menu. */
async function ecran(page, nom) {
  // Le nom d'un lien se termine parfois par un nombre ou un état.
  const lien = { name: new RegExp(`^${nom}( |$)`) };
  const entete = page.getByRole("navigation", { name: /^(Étapes|Suivi) de l'affaire$/ });
  await entete.first().waitFor();
  if (await entete.getByRole("link", lien).count()) return entete.getByRole("link", lien).click();
  // Sur téléphone, le menu s'ouvre d'abord.
  const menu = page.getByRole("button", { name: "Menu", exact: true });
  if (await menu.isVisible()) await menu.click();
  const affaire = page.getByRole("navigation", { name: "Affaire ouverte" });
  // Quitter un écran détaillé referme ce groupe en douceur : ses liens se lisent encore un instant, sans se cliquer.
  await affaire.getByRole("link", lien).click({ timeout: 1500 }).catch(async () => {
    if ((await affaire.locator("details").getAttribute("open")) === null) await affaire.getByText("Vues détaillées").click();
    await affaire.getByRole("link", lien).click();
  });
}

/** L'écran Preuves montre la fiche d'une seule preuve : la dernière déposée, ou celle choisie ici. */
async function choisir(page, preuve) {
  await page.getByRole("navigation", { name: "Preuves de l'affaire" }).getByRole("link", { name: preuve }).click();
}

/** L'écran Preuves de l'affaire d'essai, depuis le menu si elle n'est pas déjà ouverte. */
async function preuves(page, menu = false) {
  const recentes = page.getByRole("navigation", { name: "Affaires récentes" });
  if (menu) {
    await page.getByRole("link", { name: "Tableau de bord" }).first().click();
    await recentes.getByRole("link", { name: reference }).click();
  }
  await ecran(page, "Preuves");
}

/** Celui du téléphone de fatou, qui en change à la fin. */
let secretFatou;
try {
  const [{ page: awa }, { page: moussa }, { page: fatou, secret }] = await Promise.all(
    ["awa", "moussa", "fatou"].map(connecter),
  );

  await awa.getByRole("link", { name: "Ouvrir une affaire" }).click();
  await awa.getByLabel("Référence").fill(reference);
  await awa.getByLabel("Intitulé").fill("Poste suspect de la comptabilité (fictif)");
  await awa.getByRole("button", { name: "Ouvrir l'affaire" }).click();
  await ecran(awa, "Accès");
  for (const nom of ["moussa", "fatou"]) {
    const liste = awa.getByLabel("Personne");
    const option = await liste.locator("option", { hasText: `(${nom})` }).getAttribute("value");
    await liste.selectOption(option);
    await awa.getByRole("button", { name: "Donner accès" }).click();
    await awa.getByRole("listitem").filter({ hasText: nom }).getByRole("button").waitFor();
  }
  await photo(awa, "acces");

  await moussa.reload();
  await preuves(moussa, true);
  await moussa.getByRole("button", { name: "Déposer une preuve" }).click();
  const remplir = async (sha256, source = fichier) => {
    await moussa.getByLabel("Fichier", { exact: true }).setInputFiles(source);
    await moussa.getByLabel("Empreinte SHA-256").fill(sha256);
    await moussa.getByLabel("Nature").fill("Mémoire vive");
    await moussa.getByLabel("Remise par").fill("Service informatique");
    await moussa.getByLabel("Lieu", { exact: true }).fill("Dakar");
    await moussa.getByLabel("Reçue le").fill("2026-12-20T09:30");
    await moussa.getByLabel("À conserver jusqu'au").fill("2031-12-31");
    await moussa.getByLabel("Méthode de collecte").fill("Capture de la mémoire sur poste allumé");
    await moussa.getByLabel("Motif", { exact: true }).fill("Connexions inhabituelles");
    await moussa.getByLabel("Autorisation écrite").fill("Note fictive 12");
  };
  await remplir("0".repeat(64));
  await photo(moussa, "depot");
  await moussa.getByRole("button", { name: "Déposer la preuve" }).click();
  await moussa.getByRole("alert").waitFor();
  await photo(moussa, "depot-refuse");
  etape("dépôt refusé");
  await remplir(empreinte);
  await moussa.getByRole("button", { name: "Déposer la preuve" }).click();
  await moussa.getByText("Preuve déposée, relue et inscrite au journal.").waitFor();
  etape("dépôt accepté");
  await moussa.getByLabel(`SHA-256 ${empreinte}`).waitFor();
  await moussa.getByRole("button", { name: "Vérifier l'original" }).click();
  await moussa.getByText("original intact").waitFor();
  etape("original vérifié");

  await fatou.reload();
  await preuves(fatou, true);
  assert.equal(await fatou.getByRole("button", { name: "Déposer une preuve" }).count(), 0);
  await fatou.getByRole("button", { name: "Créer une copie de travail" }).click();
  await motif(fatou, "Créer la copie", "Analyse de la mémoire");
  await fatou.getByText("Copie de travail créée et vérifiée.").waitFor();
  etape("copie créée");
  await photo(fatou, "preuves");

  await fatou.getByRole("button", { name: "Analyser la mémoire" }).click();
  await motif(fatou, "Lancer l'analyse", "Processus et connexions du poste");
  await fatou.getByText("Analyse demandée.").waitFor();
  assert.equal(await fatou.getByRole("button", { name: "Détruire la copie" }).count(), 0);
  await ecran(fatou, "Analyses");
  if (MEMOIRE) {
    await fatou.getByRole("button", { name: "Voir les résultats" }).click({ timeout: 900_000 });
    etape("analyse terminée");
    await fatou.getByRole("button", { name: "Processus (121)" }).waitFor();
    await fatou.getByText("Absent de la liste active", { exact: true }).waitFor();
    await photo(fatou, "processus");
    await fatou.getByLabel("Chercher").fill("mpcmdrun");
    await fatou.getByText("3 résultats", { exact: true }).waitFor();
    await fatou.getByLabel("Chercher").fill("");
    await fatou.getByRole("button", { name: "Connexions (84)" }).click();
    await fatou.getByRole("columnheader", { name: "Adresse distante" }).waitFor();
    await photo(fatou, "connexions");
    await fatou.getByRole("button", { name: "Système (1)" }).click();
    await fatou.getByText("NtMajorVersion").waitFor();
  } else {
    await fatou.getByRole("article").getByText("Volatility n'a pas reconnu cette capture").waitFor({ timeout: 120_000 });
    etape("analyse refusée avec une explication");
  }
  await ecran(fatou, "Preuves");
  await fatou.getByRole("button", { name: "Détruire la copie" }).click();
  await photo(fatou, "motif");
  await motif(fatou, "Détruire la copie", "Analyse terminée");
  await fatou.getByText("Copie de travail détruite.").waitFor();
  if (GROS) delai = 120_000;
  for (const p of [awa, moussa, fatou]) p.setDefaultTimeout(delai);

  await ecran(fatou, "Journal");
  await fatou.locator(".chaine:not(.courte)").getByText("Copie détruite").waitFor();
  const actions = await fatou.locator(".chaine:not(.courte) strong").allTextContents();
  for (const attendue of ["Affaire ouverte", "Incident : empreinte différente", "Preuve déposée",
    "Original vérifié", "Copie créée", "Analyse demandée", "Analyse finie", "Copie détruite"])
    assert(actions.includes(attendue), `${attendue} absente du journal : ${actions}`);
  await fatou.getByText("Accès donné : Moussa Fall (moussa)").waitFor();
  await fatou.getByLabel(`SHA-256 ${"0".repeat(64)}`).waitFor();
  await photo(fatou, "journal");
  await fatou.setViewportSize({ width: 390, height: 844 });
  await photo(fatou, "journal-telephone");
  await ecran(fatou, "Preuves");
  await photo(fatou, "preuves-telephone");
  const largeur = await fatou.evaluate(() => document.documentElement.scrollWidth);
  assert(largeur <= 390, `La page déborde sur téléphone : ${largeur}px`);

  if (JOURNAUX) {
    await moussa.getByRole("button", { name: "Déposer une preuve" }).click();
    await remplir("", JOURNAUX);
    await moussa.getByRole("button", { name: "Déposer la preuve" }).click();
    await moussa.getByText("Preuve déposée, relue et inscrite au journal.").waitFor();
    await fatou.setViewportSize({ width: 1280, height: 900 });
    await fatou.reload();
    await preuves(fatou);
    const preuve = fatou.getByRole("region", { name: "journaux.zip" });
    await preuve.getByRole("button", { name: "Créer une copie de travail" }).click();
    await motif(fatou, "Créer la copie", "Analyse des journaux");
    await preuve.getByRole("button", { name: "Analyser les journaux" }).click();
    await motif(fatou, "Lancer l'analyse", "Traces d'attaque");
    await preuve.getByText("Hayabusa : déjà demandée").waitFor();
    await preuve.getByRole("button", { name: "Dater les événements" }).click();
    await motif(fatou, "Lancer l'analyse", "Suite des événements");
    await preuve.getByText("Plaso : déjà demandée").waitFor();
    await ecran(fatou, "Analyses");
    const ligne = fatou.getByRole("listitem").filter({ hasText: "Hayabusa" });
    await ligne.getByRole("button", { name: "Voir les résultats" }).click({ timeout: 900_000 });
    etape("journaux analysés");
    await fatou.getByRole("button", { name: "Alertes (14054)" }).waitFor();
    const gravites = fatou.getByRole("group", { name: "Gravité" }).getByRole("button");
    await gravites.first().waitFor();
    // Les totaux par gravité, espaces des milliers retirées, font le total des alertes.
    const nombres = (await gravites.allInnerTexts()).map((x) => Number(x.replace(/\D/g, "")));
    assert.equal(nombres.reduce((a, b) => a + b), 14054);
    await fatou.getByRole("status").filter({ hasText: /^14\D054 alertes/ }).waitFor();
    await photo(fatou, "alertes-par-regle", false);
    await fatou.getByLabel("Chercher").fill("mimikatz");
    await fatou.getByRole("button", { name: /fois : .*Mimikatz/i }).first().click();
    await fatou.getByRole("button", { name: "Revenir aux règles" }).waitFor();
    await fatou.getByRole("region", { name: "Tableau des résultats" }).waitFor();
    await photo(fatou, "alertes", false);
    await fatou.getByRole("button", { name: "Toutes les analyses" }).click();
    // Arrêtée en plein travail, l'analyse de Plaso ne laisse aucun résultat, puis se relance.
    const arretee = fatou.getByRole("listitem").filter({ hasText: "Plaso" });
    await arretee.getByText("En cours", { exact: true }).waitFor({ timeout: 60_000 });
    await arretee.getByRole("button", { name: "Arrêter l'analyse" }).click();
    await photo(fatou, "arret", false);
    await motif(fatou, "Arrêter l'analyse", "Mauvaise copie");
    await arretee.getByText("Annulée", { exact: true }).waitFor({ timeout: 30_000 });
    assert.equal(await arretee.getByRole("button").count(), 0);
    await photo(fatou, "analyse-annulee", false);
    etape("analyse arrêtée");
    await ecran(fatou, "Preuves");
    await preuve.getByRole("button", { name: "Dater les événements" }).click();
    await motif(fatou, "Lancer l'analyse", "Suite des événements");
    await preuve.getByText("Plaso : déjà demandée").waitFor();
    await ecran(fatou, "Analyses");
    const dates = fatou.getByRole("listitem").filter({ hasText: "Plaso" })
      .filter({ hasNotText: "Annulée" });
    await dates.getByRole("button", { name: "Voir les résultats" }).click({ timeout: 600_000 });
    etape("événements datés");
    await fatou.getByRole("button", { name: "Événements (60433)" }).waitFor();
    await ecran(fatou, "Synthèse");
    await fatou.getByRole("img", { name: /^Répartition de/ }).waitFor();
    await photo(fatou, "synthese", false);
    await fatou.getByRole("link", { name: "Tableau de bord" }).click();
    const etat = fatou.getByRole("region", { name: "État des affaires" });
    await etat.getByRole("img", { name: /^Alertes :/ }).waitFor();
    await photo(fatou, "tableau-de-bord", false);
    await etat.getByRole("link", { name: reference }).first().click();

    // Une affaire qui a des résultats s'ouvre sur Investigation, l'alerte la plus grave déjà expliquée.
    const vues = fatou.getByRole("navigation", { name: "Façons de lire les résultats" });
    await vues.getByRole("link", { name: "À vérifier" }).waitFor();
    await fatou.getByRole("region", { name: "Frise de l'affaire" }).getByRole("img").waitFor();
    await fatou.getByText("Signification").waitFor();
    await fatou.getByText(/^[\d\s]+, réunies en \d+ types$/).waitFor();
    await photo(fatou, "investigation", false);
    await vues.getByRole("link", { name: "Par date" }).click();
    await fatou.getByText("Constats dans l'ordre").waitFor();
    await vues.getByRole("link", { name: "Par preuve" }).click();
    await choisir(fatou, "journaux.zip");
    await fatou.getByRole("region", { name: "Contenu de journaux.zip" }).getByText("Alertes").first().waitFor();
    await photo(fatou, "investigation-preuve", false);
    etape("résultats lus depuis Investigation");
    await ecran(fatou, "Chronologie");
    await fatou.getByLabel("Du", { exact: true }).fill("11/09/2020 12:10");
    await fatou.getByLabel("au", { exact: true }).fill("11/09/2020 12:10");
    // Alerte d'Hayabusa et événement daté par Plaso, dans le même tableau.
    const tableau = fatou.getByRole("region", { name: "Tableau chronologique" });
    await tableau.getByText("Mimikatz Kirbi File Creation").waitFor();
    await tableau.getByText("Microsoft-Windows-Sysmon, événement 11").first().waitFor();
    await photo(fatou, "chronologie", false);

    // Des règles lisent le type de résultat, le texte et la date dans la question.
    await ecran(fatou, "Recherche");
    await fatou.getByLabel("Question").fill("Alertes « Kirbi » le 11 septembre 2020");
    await fatou.getByRole("button", { name: "Préparer la recherche" }).click();
    await fatou.getByText(/^Recherche préparée par des règles fixes/).waitFor();
    assert.equal(await fatou.getByRole("searchbox", { name: "Texte" }).inputValue(), "Kirbi");
    assert.equal(await fatou.getByLabel("Du", { exact: true }).inputValue(), "11/09/2020 00:00");
    assert.equal(await fatou.getByLabel("au", { exact: true }).inputValue(), "11/09/2020 23:59");
    const trouves = fatou.getByRole("region", { name: "Résultats de la recherche" });
    await trouves.getByText("Mimikatz Kirbi File Creation").first().waitFor();
    await photo(fatou, "recherche", false);
    etape("question changée en recherche");

    await fatou.getByRole("button", { name: "Exporter l'affaire" }).click();
    const attente = fatou.waitForEvent("download", { timeout: 180_000 });
    await motif(fatou, "Créer l'archive", "Remise au magistrat");
    const archive = readFileSync(await (await attente).path());
    etape("affaire exportée");
    await ecran(fatou, "Journal");
    // La Synthèse montre aussi ce geste, sans l'empreinte : attendre la chaîne du Journal.
    await fatou.locator(".chaine:not(.courte)").getByText("Affaire exportée").waitFor();
    // Le journal affiche l'empreinte par groupes de caractères.
    const empreinte = createHash("sha256").update(archive).digest("hex");
    const journal = await fatou.getByRole("article").innerText();
    assert(journal.replace(/\s/g, "").includes(empreinte), "Empreinte de l'export absente du journal");
    await photo(fatou, "export", false);
  }

  if (RESEAU) {
    if (JOURNAUX) {
      await preuves(moussa, true);
    }
    await moussa.getByRole("button", { name: "Déposer une preuve" }).click();
    await remplir("", RESEAU);
    await moussa.getByRole("button", { name: "Déposer la preuve" }).click();
    await moussa.getByText("Preuve déposée, relue et inscrite au journal.").waitFor();
    await fatou.setViewportSize({ width: 1280, height: 900 });
    await fatou.reload();
    await preuves(fatou);
    const preuve = fatou.getByRole("region", { name: "cooper-grill-dvwa.pcapng" });
    await preuve.getByRole("button", { name: "Créer une copie de travail" }).click();
    await motif(fatou, "Créer la copie", "Analyse du réseau");
    await preuve.getByRole("button", { name: "Chercher des attaques" }).click();
    await motif(fatou, "Lancer l'analyse", "Traces d'attaque");
    await fatou.getByText("Analyse demandée.").waitFor();
    await preuve.getByRole("button", { name: "Décrire les échanges" }).click();
    await motif(fatou, "Lancer l'analyse", "Échanges avec le serveur web");
    await ecran(fatou, "Analyses");
    const resultats = (outil) =>
      fatou.getByRole("listitem").filter({ hasText: outil })
        .getByRole("button", { name: "Voir les résultats" }).click({ timeout: 900_000 });
    await resultats("Zeek");
    await fatou.getByRole("button", { name: "Pages web (3)" }).click();
    await fatou.getByText("UNION+SELECT").first().waitFor();
    await photo(fatou, "reseau-web", false);
    await fatou.getByRole("button", { name: "Fichiers (3)" }).click();
    await fatou.getByText("text/html").first().waitFor();
    await fatou.getByRole("button", { name: "Connexions réseau (4)" }).click();
    await fatou.getByText("192.168.111.154:80").first().waitFor();
    await photo(fatou, "reseau-connexions", false);
    await fatou.getByRole("button", { name: "Toutes les analyses" }).click();
    await resultats("Suricata");
    etape("réseau analysé");
    await fatou.getByRole("button", { name: /^Alertes/ }).waitFor();
    await fatou.getByText("SQL").first().waitFor();
    await photo(fatou, "reseau-alertes", false);
    await ecran(fatou, "Chronologie");
    await fatou.getByLabel("Du", { exact: true }).fill("28/10/2024 19:50");
    await fatou.getByLabel("au", { exact: true }).fill("28/10/2024 19:51");
    const tableau = fatou.getByRole("region", { name: "Tableau chronologique" });
    await tableau.getByText("UNION+SELECT").first().waitFor();
    await tableau.getByText(/^(Critique|Élevée|Moyenne|Faible)$/).first().waitFor();
    await photo(fatou, "reseau-chronologie", false);
  }

  if (DISQUE) {
    if (JOURNAUX || RESEAU) await preuves(moussa, true);
    await moussa.getByRole("button", { name: "Déposer une preuve" }).click();
    await remplir("", DISQUE);
    await moussa.getByRole("button", { name: "Déposer la preuve" }).click();
    await moussa.getByText("Preuve déposée, relue et inscrite au journal.").waitFor();
    await fatou.setViewportSize({ width: 1280, height: 900 });
    await fatou.reload();
    await preuves(fatou);
    const preuve = fatou.getByRole("region", { name: "7-ntfs-undel.dd" });
    await preuve.getByRole("button", { name: "Créer une copie de travail" }).click();
    await motif(fatou, "Créer la copie", "Fichiers effacés");
    await preuve.getByRole("button", { name: "Lister les fichiers" }).click();
    await motif(fatou, "Lancer l'analyse", "Fichiers effacés");
    await ecran(fatou, "Analyses");
    await fatou.getByRole("listitem").filter({ hasText: "The Sleuth Kit" })
      .getByRole("button", { name: "Voir les résultats" }).click({ timeout: 900_000 });
    etape("disque analysé");
    await fatou.getByRole("button", { name: "Fichiers du disque (35)" }).waitFor();
    await fatou.getByLabel("Chercher").fill("mult1");
    await fatou.getByText("/mult1.dat:ADS").waitFor();
    await fatou.getByText("Effacé", { exact: true }).first().waitFor();
    await photo(fatou, "disque-fichiers", false);
    await fatou.getByLabel("Chercher").fill("");
    await fatou.getByRole("button", { name: "Partitions (1)" }).click();
    await fatou.getByText("NTFS_DEL").waitFor();
    await ecran(fatou, "Chronologie");
    await fatou.getByLabel("Du", { exact: true }).fill("29/02/2004 20:00");
    await fatou.getByLabel("au", { exact: true }).fill("29/02/2004");
    const tableau = fatou.getByRole("region", { name: "Tableau chronologique" });
    await tableau.getByText("Fichier créé").first().waitFor();
    await tableau.getByText("Fichier modifié").first().waitFor();
    await photo(fatou, "disque-chronologie", false);
  }

  if (POSTE) {
    if (JOURNAUX || RESEAU || DISQUE) await preuves(moussa, true);
    await moussa.getByRole("button", { name: "Déposer une preuve" }).click();
    await remplir("", POSTE);
    await moussa.getByRole("button", { name: "Déposer la preuve" }).click();
    await moussa.getByText("Preuve déposée, relue et inscrite au journal.").waitFor();
    await fatou.setViewportSize({ width: 1280, height: 900 });
    await fatou.reload();
    await preuves(fatou);
    const disque = fatou.getByRole("region", { name: "poste-windows.dd" });
    await disque.getByRole("button", { name: "Créer une copie de travail" }).click();
    await motif(fatou, "Créer la copie", "Journaux du poste");
    await disque.getByRole("button", { name: "Lister les fichiers" }).click();
    await motif(fatou, "Lancer l'analyse", "Journaux du poste");
    await ecran(fatou, "Analyses");
    const ligne = (preuve, outil) =>
      fatou.getByRole("listitem").filter({ hasText: preuve }).filter({ hasText: outil })
        .getByRole("button", { name: "Voir les résultats" });
    await ligne("poste-windows.dd", "The Sleuth Kit").click({ timeout: 900_000 });
    await fatou.getByRole("button", { name: "Journaux Windows (2)" }).click();
    await fatou.getByText("/Windows/System32/winevt/Logs/Security.evtx").waitFor();
    await photo(fatou, "poste-journaux", false);
    await fatou.getByRole("button", { name: "Changements notés (3)" }).click();
    await fatou.getByText("Secret.zip devient").waitFor();
    await photo(fatou, "poste-changements", false);
    await fatou.getByRole("button", { name: "Tâches planifiées (1)" }).click();
    await fatou.getByText("copie.exe -tout").waitFor();
    await photo(fatou, "poste-taches", false);
    await fatou.getByRole("button", { name: "Pages visitées (1)" }).click();
    await fatou.getByText("https://exemple.test/outils").waitFor();
    await fatou.getByRole("button", { name: "Téléchargements (1)" }).click();
    await fatou.getByText("Depuis https://exemple.test/copie.exe").waitFor();
    await photo(fatou, "poste-telechargements", false);
    // Un registre fictif : chaque sorte de fait a son tableau.
    for (const [vue, lu] of [["Programmes (1)", "UserAssist, compte Awa, 3 fois"],
      ["Démarrages (1)", "copie.exe"], ["Services (1)", "automatique"],
      ["Comptes (1)", "Administrateur"], ["Clés USB (1)", "Clé d'essai"],
      ["Saisies (1)", "10.0.0.5"], ["Réglages (2)", "Windows fictif"]]) {
      await fatou.getByRole("button", { name: vue }).click();
      await fatou.getByRole("region", { name: "Tableau des résultats" }).getByText(lu).first().waitFor();
      await photo(fatou, `poste-registre-${vue.split(" ")[0].toLowerCase()}`, false);
    }
    await fatou.getByRole("button", { name: "Journaux web (1)" }).click();
    await fatou.getByText("/xampp/apache/logs/access.log").waitFor();
    await fatou.getByRole("button", { name: "Analyser les journaux web" }).click();
    await motif(fatou, "Déposer et analyser", "Visiteurs du serveur");
    await fatou.getByText("Leur analyse est demandée.").waitFor();
    await fatou.getByRole("button", { name: "Toutes les analyses" }).click();
    await ligne("journaux-web-poste-windows.zip", "Journaux web").click({ timeout: 900_000 });
    await fatou.getByRole("button", { name: "Visiteurs (2)" }).click();
    await fatou.getByText("outil d'attaque ou de test : sqlmap (1)").waitFor();
    await photo(fatou, "web-visiteurs", false);
    await fatou.getByRole("button", { name: "Requêtes reçues (3)" }).click();
    await fatou.getByText("Indice à vérifier : script appelé dans un dossier de dépôt").waitFor();
    await photo(fatou, "web-requetes", false);
    await fatou.getByRole("button", { name: "Toutes les analyses" }).click();
    etape("journal web du disque analysé");
    await ligne("poste-windows.dd", "The Sleuth Kit").click();
    await fatou.getByRole("button", { name: "Lire les courriels et documents" }).click();
    await motif(fatou, "Déposer et analyser", "Écrits du poste");
    await fatou.getByText("Leur lecture est demandée.").waitFor();
    await fatou.getByRole("button", { name: "Toutes les analyses" }).click();
    await ligne("documents-poste-windows.zip", "Courriels et documents").click({ timeout: 300_000 });
    await fatou.getByText("/Users/Awa/Documents/lettre.txt").waitFor();
    await photo(fatou, "documents", false);
    await fatou.getByRole("button", { name: "Toutes les analyses" }).click();
    etape("documents du disque lus");
    // Les journaux Windows sortis du disque attendent encore : la Synthèse y mène.
    await ecran(fatou, "Synthèse");
    await fatou.getByRole("link", { name: "Analyser 2 journaux Windows sortis de poste-windows.dd" }).click();
    await fatou.getByRole("button", { name: "Analyser les journaux Windows" }).click();
    await motif(fatou, "Déposer et analyser", "Connexions au poste");
    await fatou.getByText("Leurs deux analyses sont demandées.").waitFor();
    await ecran(fatou, "Preuves");
    const extrait = fatou.getByRole("region", { name: /^extrait-/ });
    await extrait.getByText("depuis poste-windows.dd").waitFor();
    await ecran(fatou, "Analyses");
    await ligne("extrait-", "Hayabusa").waitFor({ timeout: 900_000 });
    await ligne("extrait-", "Plaso").waitFor({ timeout: 900_000 });
    etape("journaux du disque analysés");

    // Un disque et ses propres journaux ne se confirment pas ; d'autres journaux, si.
    if (JOURNAUX) {
      await ecran(fatou, "Liens");
      const lien = fatou.getByRole("listitem", { name: "Machine PC01" });
      await lien.waitFor({ timeout: 60_000 });
      await lien.getByRole("button", { name: "Voir les constats" }).click();
      await lien.getByRole("region", { name: "Constats de PC01" }).getByText("Nom de l'ordinateur").waitFor();
      await photo(fatou, "liens", false);
      await ecran(fatou, "Chronologie");
      await fatou.getByRole("button", { name: "Incident confirmé" }).click();
      await fatou.getByText("Confirmez d'abord des liens dans l'écran Liens.").waitFor();
      await ecran(fatou, "Liens");
      await lien.getByRole("button", { name: "Confirmer le lien" }).click();
      await motif(fatou, "Confirmer le lien", "Nom lu aux deux endroits");
      await lien.getByText("Lien confirmé").waitFor();
      await photo(fatou, "lien-confirme", false);
      await ecran(fatou, "Chronologie");
      await fatou.getByRole("button", { name: "Incident confirmé" }).click();
      await fatou.getByRole("region", { name: "Tableau chronologique" }).getByText("PC01").first().waitFor();
      await photo(fatou, "incident", false);
      await ecran(fatou, "Liens");
      await lien.getByRole("button", { name: "Rejeter le lien" }).click();
      await motif(fatou, "Rejeter le lien", "Un autre poste porte ce nom");
      await lien.getByText("Lien rejeté").waitFor();
      etape("liens confirmés et rejetés");

      // Ce texte ne vient qu'avec une réponse du noyau, même sans piste.
      await ecran(fatou, "Pistes");
      await fatou.getByText("Neuf règles seulement").waitFor();
      await ecran(fatou, "Liens");

      // Une phrase cite deux constats du lien ; Awa, responsable, valide le rapport.
      await lien.getByRole("button", { name: "Voir les constats" }).click();
      const citer = lien.getByRole("button", { name: /^Citer le constat/ });
      await citer.nth(0).click();
      await citer.nth(1).click();
      await fatou.getByText("2 constats choisis pour le rapport.").waitFor();
      await photo(fatou, "citer", false);
      await fatou.getByRole("button", { name: "Écrire la phrase" }).click();
      const champ = fatou.getByLabel("Phrase", { exact: true });
      await fatou.getByRole("button", { name: "Partir du texte des constats" }).click();
      await assert.doesNotReject(fatou.waitForFunction((c) => c.value.startsWith("Dans « "), await champ.elementHandle()));
      await photo(fatou, "phrase", false);
      await champ.fill("PC01 a joint 203.0.113.77.");
      await fatou.getByRole("button", { name: "Ajouter au rapport" }).click();
      const phrase = fatou.getByRole("listitem").filter({ hasText: "PC01 a joint 203.0.113.77." });
      await phrase.getByText("Absent des constats cités : 203.0.113.77.").waitFor();
      await phrase.getByRole("button", { name: "Source 2" }).click();
      await photo(fatou, "rapport", false);
      assert.equal(await fatou.getByRole("button", { name: "Valider le rapport" }).count(), 0);
      await ecran(awa, "Rapport");
      await awa.getByRole("button", { name: "Valider le rapport" }).click();
      await motif(awa, "Valider le rapport", "Relu avec Fatou");
      const attente = awa.waitForEvent("download");
      await awa.getByRole("button", { name: "Télécharger le rapport n° 1" }).click();
      const page = await awa.context().newPage();
      await page.setContent(readFileSync(await (await attente).path(), "utf8"));
      await page.getByText("PC01 a joint 203.0.113.77.").waitFor();
      await photo(page, "rapport-valide");
      await page.close();
      await photo(awa, "rapport-responsable");
      etape("rapport validé");
    }

    // Une horloge déclarée en avance d'une heure : le disque la transmet à ses journaux.
    await ecran(fatou, "Preuves");
    await choisir(fatou, "poste-windows.dd");
    await disque.getByRole("button", { name: "Déclarer un décalage d'horloge" }).click();
    await fatou.getByLabel("Heures").fill("1");
    await photo(fatou, "horloge", false);
    await motif(fatou, "Déclarer le décalage", "Comparée au serveur de temps");
    await fatou.getByText("Décalage d'horloge inscrit au journal.").waitFor();
    await choisir(fatou, /^extrait-/);
    await extrait.getByText("en avance de 1 h, d'après la preuve d'origine").waitFor();
    await photo(fatou, "horloge-preuves");
    await ecran(fatou, "Chronologie");
    const tableau = fatou.getByRole("region", { name: "Tableau chronologique" });
    await fatou.getByLabel("Du", { exact: true }).fill("13/02/2019 14:00");
    await fatou.getByLabel("au", { exact: true }).fill("14/02/2019");
    await tableau.getByText("Heure d'origine :").first().waitFor();
    await photo(fatou, "horloge-chronologie", false);
    await ecran(fatou, "Journal");
    await fatou.getByText("Horloge en avance de 1 h, auparavant à l'heure").waitFor();
    // Les journaux web, puis les journaux Windows.
    await fatou.getByText("Extraite de poste-windows.dd").nth(1).waitFor();
    for (const avis of JOURNAUX ? ["Lien confirmé", "Lien rejeté"] : [])
      await fatou.getByRole("listitem").filter({ hasText: avis }).getByText("PC01").waitFor();
  }

  // Un fichier choisi dans le disque, extrait puis examiné. Ce faux programme n'a que son début.
  if (POSTE) {
    await ecran(fatou, "Analyses");
    const resultats = (preuve, outil) =>
      fatou.getByRole("listitem").filter({ hasText: preuve }).filter({ hasText: outil })
        .getByRole("button", { name: "Voir les résultats" });
    const retour = fatou.getByRole("button", { name: "Toutes les analyses" });
    if (await retour.count()) await retour.click();
    await resultats("poste-windows.dd", "The Sleuth Kit").click();
    await fatou.getByRole("button", { name: /^Fichiers du disque/ }).click();
    await fatou.getByRole("searchbox").fill("Awa/copie.exe");
    await fatou.getByRole("button", { name: "Extraire /Users/Awa/copie.exe" }).click();
    await photo(fatou, "fichier-extraction", false);
    await motif(fatou, "Extraire le fichier", "Programme lancé trois fois");
    await fatou.getByText("Extraction demandée.").waitFor();
    if (await retour.count()) await retour.click();
    await resultats("poste-windows.dd", "Extraction d'un fichier").click({ timeout: 900_000 });
    await fatou.getByText(createHash("sha256").update("MZ programme fictif").digest("hex")).first().waitFor();
    await photo(fatou, "fichier-extrait", false);
    await fatou.getByRole("button", { name: "Examiner ce fichier" }).click();
    await motif(fatou, "Déposer et analyser", "Programme lancé trois fois");
    await fatou.getByText("Son examen est demandé.").waitFor();
    await retour.click();
    await resultats("fichier-poste-windows.zip", "Examen de programme").click({ timeout: 900_000 });
    await fatou.getByText("copie.exe").first().waitFor();
    // L'extraction est plus récente, mais l'écran ouvre la liste des fichiers du disque.
    await ecran(fatou, "Disque");
    await fatou.getByRole("button", { name: /^Fichiers du disque/ }).waitFor();
    await photo(fatou, "disque-apres-extraction", false);
    etape("fichier extrait du disque et examiné");
  }

  // Un script fabriqué, sans danger : il cite trois réglages de Windows qu'une règle publique cherche.
  if (POSTE) {
    const texte = String.raw`Software\Microsoft\Windows\Currentversion\Internet Settings
ProxyEnable ProxyServer http://203.0.113.77/outil.exe`;
    const script = { name: "reglages.ps1", mimeType: "text/plain", buffer: Buffer.from(texte) };
    await moussa.getByRole("button", { name: "Déposer une preuve" }).click();
    await remplir("", script);
    await moussa.getByRole("button", { name: "Déposer la preuve" }).click();
    await moussa.getByRole("region", { name: "reglages.ps1" }).waitFor();
    await fatou.reload();
    await preuves(fatou);
    const suspect = fatou.getByRole("region", { name: "reglages.ps1" });
    // Le chemin court : une seule demande pour la copie et l'analyse conseillée.
    await suspect.getByRole("button", { name: "Copier et analyser" }).click();
    assert(await fatou.getByRole("dialog").getByRole("checkbox", { name: /^Examiner le programme/ }).isChecked());
    await photo(fatou, "programme-demande", false);
    await motif(fatou, "Copier et lancer", "Script suspect");
    await fatou.getByText("Copie de travail créée et vérifiée. Analyse demandée.").waitFor();
    await ecran(fatou, "Analyses");
    await fatou.getByRole("listitem").filter({ hasText: "reglages.ps1" })
      .getByRole("button", { name: "Voir les résultats" }).click({ timeout: 900_000 });
    await fatou.getByText("Règles YARA reconnues : 1").first().waitFor();
    await photo(fatou, "programme-fiche", false);
    await fatou.getByRole("button", { name: "Règles reconnues (1)" }).click();
    await fatou.getByText("Get_Windows_Proxy_Configuration").first().waitFor();
    await photo(fatou, "programme-regles", false);
    await fatou.getByRole("button", { name: /^Textes utiles/ }).click();
    await fatou.getByText("http://203.0.113.77/outil.exe").first().waitFor();
    etape("programme examiné");
  }

  await moussa.getByRole("link", { name: "Contrôler le registre" }).click();
  await moussa.getByRole("button", { name: "Contrôler et relire les originaux" }).click();
  await moussa.getByText("Aucune anomalie.").waitFor({ timeout: 180_000 });
  await photo(moussa, "controle");

  // Espace administrateur : les comptes et le système, jamais le contenu des affaires.
  const { page: chef } = await connecter("chef");
  const jetons = [];
  chef.on("request", (r) => r.headers().authorization && jetons.push(r.headers().authorization));
  await chef.reload();
  const etatMoteurs = chef.getByRole("region", { name: "État des moteurs" });
  await etatMoteurs.waitFor();
  assert.equal(await etatMoteurs.getByText(/^(Prêt|Au travail)$/).count(), 10);
  assert.equal(await chef.getByText(reference).count(), 0);
  await photo(chef, "administration");
  const refus = await chef.request.get(`${URL_SITE}/api/affaires`, { headers: { Authorization: jetons[0] } });
  assert.equal(refus.status(), 403);

  await chef.getByRole("navigation").getByRole("link", { name: "Créer un compte" }).click();
  await chef.getByLabel("Identifiant").fill("ibra");
  await chef.getByLabel("Prénom").fill("Ibrahima");
  await chef.getByLabel("Nom", { exact: true }).fill("Diallo");
  await chef.getByLabel("Courriel").fill("ibra@exemple.test");
  // Le rôle administrateur exclut les autres, et l'écran le dit au moment du clic.
  await chef.getByRole("checkbox", { name: /^administrateur/ }).check();
  await chef.getByRole("checkbox", { name: /^auditeur/ }).check();
  await chef.getByText("Rôle décoché : administrateur.").waitFor();
  await chef.getByLabel("Motif").fill("Arrivée d'un auditeur");
  await chef.getByRole("button", { name: "Créer le compte" }).click();
  PROVISOIRES.ibra = await chef.getByRole("dialog").locator("code").innerText();
  await chef.getByRole("button", { name: "J'ai remis le mot de passe" }).click();
  await chef.getByRole("link", { name: "Ibrahima Diallo" }).click();
  await chef.getByRole("navigation", { name: "Fil d'Ariane" }).getByText("Ibrahima Diallo").waitFor();
  await photo(chef, "administration-compte");

  // L'auditeur contrôle l'administrateur, et un responsable apprend qui peut lire ses affaires.
  const { page: ibra } = await connecter("ibra");
  await ibra.getByRole("link", { name: "Journal des comptes" }).click();
  await ibra.getByText("Arrivée d'un auditeur").first().waitFor();
  await awa.reload();
  await awa.getByText(/ibra peut maintenant lire toutes les affaires/).first().waitFor();

  await chef.getByRole("button", { name: "Désactiver" }).click();
  await motif(chef, "Désactiver le compte", "Fin de la mission");
  await chef.getByRole("button", { name: "Réactiver" }).waitFor();
  await ibra.goto("about:blank");
  await ibra.goto(URL_SITE);
  await ibra.fill("#username", "ibra");
  await ibra.fill("#password", MOT_DE_PASSE);
  await ibra.click("[type=submit]");
  await ibra.getByText(/désactivé/).first().waitFor();
  etape("compte créé, contrôlé puis désactivé par l'administrateur");

  // Deuxième connexion : le code est exigé, et un code faux est refusé.
  await fatou.setViewportSize({ width: 1280, height: 900 });
  await fatou.getByRole("button", { name: "Se déconnecter" }).click();
  await fatou.fill("#username", "fatou");
  await fatou.fill("#password", MOT_DE_PASSE);
  await fatou.click("[type=submit]");
  await fatou.fill("#otp", "000000");
  await fatou.click("[type=submit]");
  await fatou.getByText("Code d'authentification invalide").or(fatou.locator("#input-error-otp")).first().waitFor();
  await photo(fatou, "code-refuse");
  assert.equal(await fatou.getByRole("button", { name: "Se déconnecter" }).count(), 0);
  // Le code suivant est accepté d'avance : le code courant a déjà servi à l'enregistrement.
  const periode = Math.floor(Date.now() / 30_000);
  await fatou.fill("#otp", codeUnique(secret, 1));
  assert.equal(await fatou.locator("#confiance").isChecked(), false);
  await fatou.check("#confiance");
  await fatou.click("[type=submit]");
  await fatou.getByRole("button", { name: "Se déconnecter" }).waitFor();

  // Troisième connexion, sur un appareil de confiance : le mot de passe suffit.
  const reconnecter = async () => {
    await fatou.getByRole("button", { name: "Se déconnecter" }).click();
    await fatou.fill("#username", "fatou");
    await fatou.fill("#password", MOT_DE_PASSE);
    await fatou.click("[type=submit]");
  };
  await reconnecter();
  await fatou.getByRole("button", { name: "Se déconnecter" }).waitFor();
  // L'administrateur retire l'appareil : le code est de nouveau exigé.
  await chef.getByRole("navigation", { name: "Administration" }).getByRole("link", { name: "Comptes", exact: true }).click();
  await chef.getByRole("link", { name: "Fatou Sarr" }).click();
  const appareils = chef.getByRole("region", { name: "Appareils de confiance" });
  await appareils.getByText(/sans code jusqu'au/).waitFor();
  await photo(chef, "appareils-de-confiance");
  await appareils.getByRole("button", { name: "Retirer" }).click();
  await motif(chef, "Retirer les appareils", "Ordinateur rendu");
  await appareils.getByText("le code est demandé à chaque connexion").waitFor();
  await fatou.goto("about:blank");
  await fatou.goto(URL_SITE);
  await fatou.fill("#username", "fatou");
  await fatou.fill("#password", MOT_DE_PASSE);
  await fatou.click("[type=submit]");
  await fatou.locator("#otp").waitFor();
  etape("appareil de confiance reconnu, puis retiré par l'administrateur");

  // La personne fait de nouveau confiance à son appareil, puis le retire elle-même.
  // Un code ne sert qu'une fois : attendre celui qui suit le dernier employé.
  while (Date.now() / 30_000 < periode + 1) await fatou.waitForTimeout(1000);
  let dernier = Math.floor(Date.now() / 30_000) + 1;
  await fatou.fill("#otp", codeUnique(secret, 1));
  await fatou.check("#confiance");
  await fatou.click("[type=submit]");
  await reconnecter();
  await fatou.getByRole("link", { name: "Mon compte, Fatou Sarr" }).click();
  await fatou.getByRole("region", { name: "Appareils de confiance" }).getByRole("button", { name: "Oublier mes appareils" }).click();
  await photo(fatou, "oublier-mes-appareils");
  await fatou.getByRole("dialog").getByRole("button", { name: "Oublier mes appareils" }).click();
  await fatou.fill("#username", "fatou");
  await fatou.fill("#password", MOT_DE_PASSE);
  await fatou.click("[type=submit]");
  await fatou.locator("#otp").waitFor();
  await chef.getByRole("navigation").getByRole("link", { name: "Journal des comptes" }).click();
  await chef.getByText("Appareils de confiance retirés par la personne").first().waitFor();
  etape("appareils de confiance retirés par la personne elle-même");

  // Chacun change ses informations ; le journal garde l'ancienne valeur, et les droits ne bougent pas.
  await awa.goto(`${URL_SITE}/#mon-compte`);
  await awa.getByLabel("Nom", { exact: true }).fill("Ndiaye Ba");
  await awa.getByRole("button", { name: "Enregistrer" }).click();
  await awa.getByRole("link", { name: "Mon compte, Awa Ndiaye Ba" }).waitFor();
  await photo(awa, "mon-compte");
  await chef.reload();
  await chef.getByText("Nom : Ndiaye Ba, avant : Ndiaye").first().waitFor();
  etape("informations changées par la personne");

  // Changer de téléphone demande le mot de passe et un code de l'ancien, qui cesse ensuite de servir.
  /** Un code jamais employé : Keycloak refuse deux fois le même, et accepte le suivant d'avance. */
  const codeNeuf = async (s) => {
    while (Date.now() / 30_000 < dernier) await fatou.waitForTimeout(1000);
    dernier = Math.floor(Date.now() / 30_000) + 1;
    return codeUnique(s, 1);
  };
  await fatou.fill("#otp", await codeNeuf(secret));
  await fatou.click("[type=submit]");
  await fatou.getByRole("link", { name: "Mon compte, Fatou Sarr" }).click();
  await fatou.getByRole("button", { name: "Changer de téléphone" }).waitFor();
  // Keycloak compte en secondes entières : une connexion faite dans la même seconde ne serait pas redemandée.
  await fatou.waitForTimeout(2000);
  await fatou.getByRole("button", { name: "Changer de téléphone" }).click();
  await fatou.fill("#password", MOT_DE_PASSE);
  await fatou.click("[type=submit]");
  await fatou.fill("#otp", await codeNeuf(secret));
  await fatou.click("[type=submit]");
  const nouveauSecret = fatou.locator("input[name=totpSecret]");
  await nouveauSecret.waitFor({ state: "attached" });
  await photo(fatou, "changer-de-telephone");
  secretFatou = await nouveauSecret.inputValue();
  await fatou.fill("#totp", codeUnique(secretFatou));
  await fatou.fill("#userLabel", "Téléphone d'essai");
  await fatou.click("[type=submit]");
  await fatou.getByText("Le nouveau téléphone remplace l'ancien.").waitFor();
  await fatou.getByText("Téléphone « Téléphone d'essai »").waitFor();
  assert.equal(await fatou.getByText("Votre changement de téléphone n'est pas fini").count(), 0);
  etape("téléphone changé par la personne");

  for (const p of [awa, moussa, fatou, chef, ibra]) assert.deepEqual(p.erreurs, []);
  console.log("Parcours réussi.");
  if (SESSIONS) {
    // Les essais de connexion ont fermé la session gardée. Un code ne sert qu'une fois : attendre un code neuf.
    const contexte = await navigateur.newContext({ ignoreHTTPSErrors: true, locale: "fr-FR" });
    const page = await contexte.newPage();
    await page.waitForTimeout(61_000);
    await page.goto(URL_SITE);
    await page.fill("#username", "fatou");
    await page.fill("#password", MOT_DE_PASSE);
    await page.click("[type=submit]");
    await page.fill("#otp", codeUnique(secretFatou));
    await page.click("[type=submit]");
    await page.getByRole("button", { name: "Se déconnecter" }).waitFor();
    await contexte.storageState({ path: `${SESSIONS}/fatou.json` });
  }
} catch (e) {
  for (const [i, c] of navigateur.contexts().entries())
    // Une photo ratée ne doit pas cacher l'erreur d'origine.
    for (const p of c.pages()) await photo(p, `echec-${i}`, false).catch(console.error);
  throw e;
} finally {
  await navigateur.close();
}
