// Recette : ce que le parcours normal ne montre pas. Droits, fichiers abîmés, saisies fausses.
// Chaque cas est noté et la recette continue : un défaut n'en cache pas un autre.
// Comptes : rita (responsable), gael (gardien), ana, binta et exter (analystes), aude (auditeur).
import { createHash, createHmac, randomBytes } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { createRequire } from "node:module";

const { chromium } = createRequire(import.meta.url)("playwright");
const URL_SITE = process.env.FORENSICX_URL ?? "https://localhost:8443";
const MOT_DE_PASSE = process.env.FORENSICX_ESSAI_MOT_DE_PASSE;
const PROVISOIRES = JSON.parse(process.env.FORENSICX_ESSAI_PROVISOIRES ?? "{}");
const FICHIERS = process.env.FORENSICX_RECETTE_FICHIERS;
const IMAGES = process.env.FORENSICX_ESSAI_IMAGES;
const SECRETS = process.env.FORENSICX_RECETTE_SECRETS;
const SEULEMENT = process.env.FORENSICX_RECETTE_CAS?.split(",");
if (IMAGES) mkdirSync(IMAGES, { recursive: true });
const secrets = SECRETS && existsSync(SECRETS) ? JSON.parse(readFileSync(SECRETS, "utf8")) : {};
const attendre = (ms) => new Promise((r) => setTimeout(r, ms));

function codeUnique(secret) {
  const compteur = Buffer.alloc(8);
  compteur.writeBigUInt64BE(BigInt(Math.floor(Date.now() / 30_000)));
  const h = createHmac("sha1", secret).update(compteur).digest();
  const p = h.at(-1) & 15;
  return String((h.readUInt32BE(p) & 0x7fffffff) % 1_000_000).padStart(6, "0");
}

const navigateur = await chromium.launch();
const gens = {};
async function connecter(nom) {
  const contexte = await navigateur.newContext({
    ignoreHTTPSErrors: true, locale: "fr-FR", viewport: { width: 1280, height: 900 },
  });
  const page = await contexte.newPage();
  page.setDefaultTimeout(20_000);
  const g = { page, nom, erreurs: [], jeton: "" };
  page.on("pageerror", (e) => g.erreurs.push(e.message));
  page.on("console", (m) => m.type() === "error" && g.erreurs.push(`console : ${m.text()}`));
  page.on("request", (r) => {
    const a = r.headers().authorization;
    if (a) g.jeton = a;
  });
  await page.goto(URL_SITE);
  await page.fill("#username", nom);
  await page.fill("#password", secrets[nom] ? MOT_DE_PASSE : (PROVISOIRES[nom] ?? MOT_DE_PASSE));
  await page.click("[type=submit]");
  const arrivee = page.getByRole("button", { name: "Se déconnecter" });
  const nouveau = page.locator("#password-new");
  const changer = async () => {
    await page.fill("#password-new", MOT_DE_PASSE);
    await page.fill("#password-confirm", MOT_DE_PASSE);
    await page.click("[type=submit]");
  };
  if (secrets[nom]) {
    await page.locator("#otp").waitFor();
    await page.fill("#otp", codeUnique(secrets[nom]));
    await page.click("[type=submit]");
  } else {
    const champ = page.locator("input[name=totpSecret]");
    await champ.or(nouveau).first().waitFor({ state: "attached" });
    if (await nouveau.count()) await changer();
    await champ.waitFor({ state: "attached" });
    secrets[nom] = await champ.inputValue();
    await page.fill("#totp", codeUnique(secrets[nom]));
    await page.click("[type=submit]");
    await arrivee.or(nouveau).first().waitFor();
    if (await nouveau.count()) await changer();
    if (SECRETS) writeFileSync(SECRETS, JSON.stringify(secrets));
  }
  await arrivee.waitFor();
  gens[nom] = g;
  return g;
}
async function api(nom, methode, chemin, corps, brut = false) {
  const g = gens[nom];
  const charge = JSON.parse(Buffer.from(g.jeton.split(".")[1], "base64url"));
  if (charge.exp * 1000 < Date.now() + 20_000) {
    await g.page.reload();
    await g.page.getByRole("button", { name: "Se déconnecter" }).waitFor();
    await attendre(800);
  }
  const r = await g.page.context().request.fetch(`${URL_SITE}/api${chemin}`, {
    method: methode, timeout: 600_000,
    headers: { Authorization: g.jeton, "Content-Type": brut ? "application/octet-stream" : "application/json" },
    data: corps === undefined ? undefined : brut ? corps : JSON.stringify(corps),
  });
  const texte = await r.text();
  let json;
  try { json = JSON.parse(texte); } catch { json = texte; }
  return { code: r.status(), json, detail: json?.detail };
}
const fiche = (nom, plus = {}) => ({
  nom, nature: "Essai", remettant: "Recette", lieu: "Dakar", recue_le: "2026-12-20T09:30:00Z",
  methode: "Fichier fabriqué", motif: "Recette", autorisation: "Aucune, fictif",
  conserver_jusqu_au: "2031-12-31", sha256: null, ...plus,
});
async function deposer(affaire, nom, contenu, plus) {
  const r = await api("gael", "POST", `/affaires/${affaire}/receptions`, fiche(nom, plus));
  if (r.code !== 201) return r;
  return api("gael", "PUT", `/receptions/${r.json.id}/contenu`, contenu, true);
}
async function analyser(affaire, preuve, outil, delai = 300_000) {
  const c = await api("ana", "POST", `/preuves/${preuve}/copies`, { motif: "Recette" });
  if (c.code !== 201) return { etat: `copie ${c.code}`, message: c.detail };
  const a = await api("ana", "POST", "/analyses", { copie_id: c.json.id, outil, motif: "Recette" });
  if (a.code !== 201) return { etat: `demande ${a.code}`, message: a.detail };
  const fin = Date.now() + delai;
  while (Date.now() < fin) {
    const x = (await api("ana", "GET", `/analyses?affaire=${affaire}`)).json.find((l) => l.id === a.json.id);
    if (x.finie_le) return { ...x, copie: c.json.id };
    await attendre(1500);
  }
  return { etat: "PAS FINIE", message: `après ${delai / 1000} s` };
}
const bilan = [];
async function cas(nom, fn) {
  if (SEULEMENT && !SEULEMENT.some((s) => nom.startsWith(s))) return;
  try {
    const r = await fn();
    bilan.push([nom, "vu", r]);
    console.log(`• ${nom} → ${typeof r === "string" ? r : JSON.stringify(r)}`);
  } catch (e) {
    bilan.push([nom, "ERREUR", e.message]);
    console.log(`✗ ${nom} → ${e.message.split("\n").slice(0, 3).join(" | ")}`);
  }
}
/** Le lien d'un écran de l'affaire ouverte. Son nom se termine parfois par un nombre ou un état. */
const ecran = (page, nom) => page
  .getByRole("navigation", { name: /^(Étapes de l'affaire|Suivi de l'affaire|Affaire ouverte)$/ })
  .getByRole("link", { name: new RegExp(`^${nom}( |$)`) });
/** Les vues détaillées sont repliées dans le menu. */
const detailler = async (page) => {
  const vues = page.getByRole("navigation", { name: "Affaire ouverte" }).locator("details");
  await vues.waitFor();
  if (!(await vues.evaluate((d) => d.open))) await vues.locator("summary").click();
};
const photo = (p, nom) => IMAGES && p.screenshot({ path: `${IMAGES}/${nom}.png` });
const dire = (r) => `${r.code} ${typeof r.detail === "string" ? r.detail : JSON.stringify(r.detail ?? r.json).slice(0, 300)}`;
const resume = (x) => `${x.etat} | ${x.message} | ${JSON.stringify(x.constats ?? null)}`;
const lire = (f) => readFileSync(`${FICHIERS}/${f}`);

for (const nom of ["rita", "gael", "ana", "binta", "aude", "exter"]) await connecter(nom);
const marque = randomBytes(3).toString("hex");
const ouvrir = async (suffixe) =>
  (await api("rita", "POST", "/affaires", { reference: `RECETTE-${marque}-${suffixe}`, intitule: `Recette ${suffixe}` })).json.id;
const affaire = await ouvrir("A");
const personnes = (await api("rita", "GET", "/utilisateurs")).json;
const sujet = (n) => personnes.find((p) => p.identifiant === n).sujet;
for (const n of ["gael", "ana"]) await api("rita", "POST", `/affaires/${affaire}/membres`, { sujet: sujet(n) });
const petite = Buffer.from(`petite preuve ${marque}`);
const p1 = (await deposer(affaire, "note.raw", petite)).json.id;
const c1 = (await api("ana", "POST", `/preuves/${p1}/copies`, { motif: "Recette" })).json.id;

// --- Droits
const refus = {
  "gael ouvre une affaire": ["gael", "POST", "/affaires", { reference: "X", intitule: "X" }],
  "ana ouvre une affaire": ["ana", "POST", "/affaires", { reference: "X", intitule: "X" }],
  "aude ouvre une affaire": ["aude", "POST", "/affaires", { reference: "X", intitule: "X" }],
  "ana prépare un dépôt": ["ana", "POST", `/affaires/${affaire}/receptions`, fiche("x")],
  "rita crée une copie": ["rita", "POST", `/preuves/${p1}/copies`, { motif: "x" }],
  "gael crée une copie": ["gael", "POST", `/preuves/${p1}/copies`, { motif: "x" }],
  "gael détruit une copie": ["gael", "POST", `/copies/${c1}/destruction`, { motif: "x" }],
  "gael lance une analyse": ["gael", "POST", "/analyses", { copie_id: c1, outil: "volatility", motif: "x" }],
  "aude lance une analyse": ["aude", "POST", "/analyses", { copie_id: c1, outil: "volatility", motif: "x" }],
  "gael exporte": ["gael", "POST", "/exports", { affaire_id: affaire, motif: "x" }],
  "aude exporte": ["aude", "POST", "/exports", { affaire_id: affaire, motif: "x" }],
  "ana clôture": ["ana", "POST", `/affaires/${affaire}/cloture`, { motif: "x" }],
  "ana donne accès": ["ana", "POST", `/affaires/${affaire}/membres`, { sujet: "x" }],
  "ana lance le contrôle": ["ana", "POST", "/controle", undefined],
  "rita lance le contrôle": ["rita", "POST", "/controle", undefined],
  "exter lit l'affaire": ["exter", "GET", `/affaires/${affaire}`],
  "exter lit le journal": ["exter", "GET", `/affaires/${affaire}/historique`],
  "exter lit les analyses": ["exter", "GET", `/analyses?affaire=${affaire}`],
  "exter lit la chronologie": ["exter", "GET", `/chronologie?affaire=${affaire}`],
  "exter copie la preuve": ["exter", "POST", `/preuves/${p1}/copies`, { motif: "x" }],
  "exter analyse la copie": ["exter", "POST", "/analyses", { copie_id: c1, outil: "volatility", motif: "x" }],
  "exter exporte": ["exter", "POST", "/exports", { affaire_id: affaire, motif: "x" }],
  "aude vérifie un original": ["aude", "POST", `/preuves/${p1}/verification`],
};
for (const [nom, a] of Object.entries(refus)) await cas(`D ${nom}`, async () => dire(await api(...a)));
await cas("D aude lit l'affaire (attendu 200)", async () => (await api("aude", "GET", `/affaires/${affaire}`)).code);
await cas("D aude contrôle (attendu 200)", async () => dire(await api("aude", "POST", "/controle?complet=true")));
await cas("D aude, boutons visibles", async () => {
  const { page } = gens.aude;
  await page.goto(`${URL_SITE}/#${affaire}`);
  await ecran(page, "Preuves").waitFor();
  return (await page.getByRole("main").getByRole("button").allInnerTexts()).join(" / ");
});
await cas("D exter ouvre l'adresse de l'affaire", async () => {
  const { page } = gens.exter;
  await page.goto(`${URL_SITE}/#${affaire}`);
  await attendre(1500);
  await photo(page, "exter");
  return page.getByRole("main").innerText();
});
await cas("D accès retiré pendant que la page est ouverte", async () => {
  await api("rita", "POST", `/affaires/${affaire}/membres`, { sujet: sujet("exter") });
  const { page } = gens.exter;
  await page.reload();
  await ecran(page, "Journal").waitFor();
  await api("rita", "DELETE", `/affaires/${affaire}/membres/${sujet("exter")}`);
  await ecran(page, "Journal").click();
  await attendre(1000);
  await photo(page, "acces-retire");
  return (await page.getByRole("main").innerText()).slice(0, 400);
});
await cas("D rita se retire elle-même", async () =>
  dire(await api("rita", "DELETE", `/affaires/${affaire}/membres/${sujet("rita")}`)));

// --- Saisies
const saisies = {
  "référence déjà prise": ["rita", "POST", "/affaires", { reference: `RECETTE-${marque}-A`, intitule: "x" }],
  "référence en minuscules": ["rita", "POST", "/affaires", { reference: `recette-${marque}-a`, intitule: "Doublon ?" }],
  "référence faite d'espaces": ["rita", "POST", "/affaires", { reference: "   ", intitule: "x" }],
  "reçue dans le futur": ["gael", "POST", `/affaires/${affaire}/receptions`, fiche("x", { recue_le: "2030-01-01T00:00:00Z" })],
  "conservation déjà passée": ["gael", "POST", `/affaires/${affaire}/receptions`, fiche("x", { conserver_jusqu_au: "2020-01-01" })],
  "nom avec un chemin": ["gael", "POST", `/affaires/${affaire}/receptions`, fiche("../../etc/x")],
  "nom de 300 lettres": ["gael", "POST", `/affaires/${affaire}/receptions`, fiche("é".repeat(300))],
  "caractère nul": ["gael", "POST", `/affaires/${affaire}/receptions`, fiche("x", { lieu: "a\u0000b" })],
  "motif avec caractère nul": ["ana", "POST", `/preuves/${p1}/copies`, { motif: "a\u0000b" }],
  "empreinte fausse": ["gael", "POST", `/affaires/${affaire}/receptions`, fiche("x", { sha256: "abc" })],
  "identifiant d'affaire faux": ["rita", "GET", "/affaires/abc"],
  "affaire inconnue": ["rita", "GET", "/affaires/00000000-0000-4000-8000-000000000000"],
  "accès à une personne inconnue": ["rita", "POST", `/affaires/${affaire}/membres`, { sujet: "inconnu" }],
  "accès donné deux fois": ["rita", "POST", `/affaires/${affaire}/membres`, { sujet: sujet("ana") }],
  "outil inconnu": ["ana", "POST", "/analyses", { copie_id: c1, outil: "rm", motif: "x" }],
  "date de chronologie fausse": ["ana", "GET", `/chronologie?affaire=${affaire}&debut=hier`],
};
for (const [nom, a] of Object.entries(saisies)) await cas(`S ${nom}`, async () => dire(await api(...a)));
await cas("S dépôt reçu avec une fiche au caractère nul", async () => dire(await deposer(affaire, "nul.raw", Buffer.from("n" + marque), { lieu: "a\u0000b" })));
await cas("S fichier vide", async () => dire(await deposer(affaire, "vide.raw", Buffer.alloc(0))));
await cas("S même contenu deux fois", async () => dire(await deposer(affaire, "double.raw", petite)));
await cas("S page adresse fausse #abc", async () => {
  const { page } = gens.rita;
  await page.goto(`${URL_SITE}/#abc`);
  await attendre(1000);
  return page.getByRole("main").innerText();
});
await cas("S chronologie, fin avant début", async () => {
  const { page } = gens.ana;
  await page.goto(`${URL_SITE}/#${affaire}`);
  await page.reload();
  await detailler(page);
  await ecran(page, "Chronologie").click();
  await page.getByLabel("Du", { exact: true }).fill("12/09/2020");
  await page.getByLabel("au", { exact: true }).fill("11/09/2020");
  await attendre(1200);
  return (await page.getByRole("main").innerText()).split("\n").slice(-6).join(" / ");
});
await cas("S motif d'espaces dans la boîte", async () => {
  const { page } = gens.ana;
  await ecran(page, "Preuves").click();
  await page.getByRole("button", { name: "Créer une copie de travail" }).first().click();
  const boite = page.getByRole("dialog");
  await boite.getByLabel("Motif").fill("    ");
  await boite.getByRole("button", { name: "Créer la copie" }).click();
  await attendre(500);
  const ouverte = await boite.isVisible();
  await boite.getByRole("button", { name: "Annuler" }).click();
  return `boîte encore ouverte : ${ouverte}`;
});
await cas("S double clic sur créer la copie", async () => {
  const { page } = gens.ana;
  const avant = (await api("ana", "GET", `/affaires/${affaire}`)).json.copies.length;
  await page.getByRole("button", { name: "Créer une copie de travail" }).first().click();
  await page.getByRole("dialog").getByLabel("Motif").fill("Double clic");
  await page.getByRole("dialog").getByRole("button", { name: "Créer la copie" }).dblclick({ timeout: 3000 }).catch(() => {});
  await attendre(2500);
  return `copies ajoutées : ${(await api("ana", "GET", `/affaires/${affaire}`)).json.copies.length - avant}`;
});

// --- Boutons proposés selon le nom du fichier
await cas("B outils proposés par extension", async () => {
  const b = await ouvrir("B");
  for (const n of ["gael", "ana"]) await api("rita", "POST", `/affaires/${b}/membres`, { sujet: sujet(n) });
  const noms = ["a.vmdk", "a.vhdx", "a.qcow2", "a.E02", "a.txt", "a.log", "a.pdf", "a.7z", "a.mem", "a.vmem", "a.EVTX", "a.iso", "sansextension",
    `piège "<img src=x onerror=alert(1)>" é.pcap`, "=cmd|calc.dd"];
  const vus = [];
  for (const n of noms) {
    const r = await deposer(b, n, Buffer.from(n + marque));
    if (r.code !== 201) { vus.push(`${n} : dépôt ${dire(r)}`); continue; }
    await api("ana", "POST", `/preuves/${r.json.id}/copies`, { motif: "x" });
  }
  const { page } = gens.ana;
  await page.goto(`${URL_SITE}/#${b}/preuves`);
  await page.reload();
  const liste = page.getByRole("navigation", { name: "Preuves de l'affaire" }).getByRole("link");
  await liste.first().waitFor();
  for (const lien of await liste.all()) {
    const nom = await lien.locator(".mono").innerText();
    await lien.click();
    const fiche = page.getByRole("region", { name: nom, exact: true });
    vus.push(`${nom} : ${(await fiche.getByRole("button").allInnerTexts()).join(", ")}`);
  }
  await photo(page, "extensions");
  return "\n   " + vus.join("\n   ");
});

// --- Fichiers abîmés ou faux
const abimes = [
  ["aleatoire.evtx", "hayabusa"], ["aleatoire.evtx", "plaso"], ["aleatoire.zip", "hayabusa"], ["aleatoire.zip", "plaso"],
  ["tronque.zip", "hayabusa"], ["tronque.zip", "plaso"], ["sansjournal.zip", "hayabusa"], ["sansjournal.zip", "plaso"],
  ["chiffre.zip", "hayabusa"], ["chiffre.zip", "plaso"], ["chemins.zip", "hayabusa"], ["chemins.zip", "plaso"],
  ["unjournal.evtx", "hayabusa"], ["unjournal.evtx", "plaso"], ["journalcoupe.evtx", "hayabusa"], ["journalcoupe.evtx", "plaso"], ["blocabime.evtx", "hayabusa"], ["blocabime.evtx", "plaso"], ["journaltronque.evtx", "hayabusa"], ["journaltronque.evtx", "plaso"],
  ["aleatoire.pcap", "suricata"], ["aleatoire.pcap", "zeek"], ["tronque.pcap", "suricata"], ["tronque.pcap", "zeek"],
  ["entete.pcap", "suricata"], ["entete.pcap", "zeek"], ["tronque.pcapng", "suricata"], ["tronque.pcapng", "zeek"],
  ["aleatoire.dd", "sleuthkit"], ["tronque.dd", "sleuthkit"], ["zeros.dd", "sleuthkit"], ["faux.E01", "sleuthkit"], ["abime.dd", "sleuthkit"],
  ["coupe-partitions.dd", "sleuthkit"], ["coupe-fat.dd", "sleuthkit"], ["journaux-en.dd", "sleuthkit"], ["aleatoire.raw", "volatility"], ["tronquee.dmp", "volatility"], ["texte.txt", "volatility"],
];
const deposes = {};
let x;
await cas("F ouverture", async () => {
  x = await ouvrir("F");
  for (const n of ["gael", "ana"]) await api("rita", "POST", `/affaires/${x}/membres`, { sujet: sujet(n) });
  return x;
});
for (const [f, outil] of abimes)
  await cas(`F ${outil} sur ${f}`, async () => {
    x ??= await ouvrir("F");
    if (!deposes[f]) {
      const r = await deposer(x, f, lire(f));
      if (r.code !== 201) return `dépôt ${dire(r)}`;
      deposes[f] = r.json.id;
    }
    const debut = Date.now();
    const a = await analyser(x, deposes[f], outil);
    return `${((Date.now() - debut) / 1000).toFixed(0)} s | ${resume(a)}`;
  });

// --- Moteur arrêté, puis coupé pendant une analyse. Les arrêts se font à la main sur le serveur.
const suivre = async (affaire, demandes, delai = 420_000) => {
  const copies = {}, etats = {}, lignes = [], debut = Date.now();
  for (const n of ["gael", "ana"]) await api("rita", "POST", `/affaires/${affaire}/membres`, { sujet: sujet(n) });
  for (const [f, outil] of demandes) {
    copies[f] ??= (await deposer(affaire, f, lire(f))).json.id;
    const c = await api("ana", "POST", `/preuves/${copies[f]}/copies`, { motif: "Recette" });
    await api("ana", "POST", "/analyses", { copie_id: c.json.id, outil, motif: "Recette" });
  }
  while (Date.now() - debut < delai) {
    let r;
    try { r = await api("ana", "GET", `/analyses?affaire=${affaire}`); } catch (e) { r = { code: e.message.slice(0, 80) }; }
    const vus = r.code === 200 ? r.json.map((x) => [x.outil, `${x.etat} | ${x.message}`]) : [["service", String(r.code)]];
    for (const [cle, etat] of vus)
      if (etats[cle] !== etat) {
        etats[cle] = etat;
        console.log(`   ${((Date.now() - debut) / 1000).toFixed(0)} s ${cle} : ${etat}`);
        lignes.push(cle);
      }
    if (r.code === 200 && r.json.every((x) => x.finie_le)) break;
    await attendre(1000);
  }
  return `${lignes.length} changements`;
};
await cas("A arrêté", async () => suivre(await ouvrir("ARRET"), [["unjournal.evtx", "hayabusa"], ["unjournal.evtx", "plaso"]]));
await cas("A coupé", async () => suivre(await ouvrir("COUPE"), [["tronque.pcap", "suricata"]]));

// --- Cycle de vie
await cas("C clôture avec copies restantes", async () => dire(await api("rita", "POST", `/affaires/${affaire}/cloture`, { motif: "x" })));
await cas("C deux demandes en même temps", async () => {
  const r = await Promise.all([1, 2].map(() => api("ana", "POST", "/analyses", { copie_id: c1, outil: "volatility", motif: "x" })));
  return r.map(dire).join(" ; ");
});
await cas("C destruction pendant l'analyse", async () => dire(await api("ana", "POST", `/copies/${c1}/destruction`, { motif: "x" })));
await cas("C suite de l'analyse sans copie", async () => {
  await attendre(8000);
  return (await api("ana", "GET", `/analyses?affaire=${affaire}`)).json.map(resume).join(" ; ");
});
await cas("C analyse d'une copie détruite", async () => dire(await api("ana", "POST", "/analyses", { copie_id: c1, outil: "volatility", motif: "x" })));
await cas("C destruction deux fois", async () => dire(await api("ana", "POST", `/copies/${c1}/destruction`, { motif: "x" })));
await cas("C clôture puis actions", async () => {
  const a = (await api("ana", "GET", `/affaires/${affaire}`)).json;
  for (const c of a.copies.filter((c) => !c.detruite_le)) await api("ana", "POST", `/copies/${c.id}/destruction`, { motif: "x" });
  const vus = [`clôture ${dire(await api("rita", "POST", `/affaires/${affaire}/cloture`, { motif: "Fin" }))}`];
  vus.push(`dépôt ${dire(await deposer(affaire, "tard.raw", Buffer.from("tard" + marque)))}`);
  vus.push(`copie ${dire(await api("ana", "POST", `/preuves/${p1}/copies`, { motif: "x" }))}`);
  vus.push(`accès ${dire(await api("rita", "POST", `/affaires/${affaire}/membres`, { sujet: sujet("exter") }))}`);
  vus.push(`vérification ${dire(await api("gael", "POST", `/preuves/${p1}/verification`))}`);
  vus.push(`export ${(await api("ana", "POST", "/exports", { affaire_id: affaire, motif: "x" })).code}`);
  vus.push(`clôture ${dire(await api("rita", "POST", `/affaires/${affaire}/cloture`, { motif: "Fin" }))}`);
  return "\n   " + vus.join("\n   ");
});
await cas("C journal affiché", async () => {
  const { page } = gens.ana;
  await page.goto(`${URL_SITE}/#${affaire}`);
  await page.reload();
  await ecran(page, "Journal").click();
  await attendre(1200);
  await photo(page, "journal");
  return (await page.locator(".chaine:not(.courte) strong").allInnerTexts()).join(" / ");
});
// --- Deux analystes en même temps, sur la même affaire
const ensemble = (methode, chemin, corps) =>
  Promise.all(["ana", "binta"].map((n) => api(n, methode, chemin, corps).then((r) => ({ n, ...r }))));
const issues = (r) => r.map((x) => `${x.n} ${x.code < 300 ? x.code : dire(x)}`).join(" ; ");
let m, pm;
const copieDe = async (qui) => (await api(qui, "POST", `/preuves/${pm}/copies`, { motif: "x" })).json.id;
const uneAnalyse = async (id) =>
  (await api("ana", "GET", `/analyses?affaire=${m}`)).json.find((l) => l.id === id);
await cas("M ouverture", async () => {
  m = await ouvrir("M");
  for (const n of ["gael", "ana", "binta"]) await api("rita", "POST", `/affaires/${m}/membres`, { sujet: sujet(n) });
  pm = (await deposer(m, "journaux.zip", lire("journaux.zip"))).json.id;
  return m;
});
await cas("M vingt copies créées ensemble", async () => {
  const r = (await Promise.all(Array.from({ length: 10 }, () => ensemble("POST", `/preuves/${pm}/copies`, { motif: "x" })))).flat();
  const detruites = await Promise.all(r.map((x) => api(x.n, "POST", `/copies/${x.json.id}/destruction`, { motif: "x" })));
  return `créées ${r.filter((x) => x.code === 201).length}, détruites ${detruites.filter((x) => x.code < 300).length}`;
});
await cas("M même analyse demandée ensemble", async () => {
  const c = await copieDe("ana");
  const r = await ensemble("POST", "/analyses", { copie_id: c, outil: "plaso", motif: "x" });
  const id = r.find((x) => x.code === 201).json.id;
  while ((await uneAnalyse(id)).etat !== "en_cours") await attendre(500);
  const a = await ensemble("POST", `/analyses/${id}/annulation`, { motif: "x" });
  while (!(await uneAnalyse(id)).finie_le) await attendre(500);
  const d = await ensemble("POST", `/copies/${c}/destruction`, { motif: "x" });
  return `\n   demande : ${issues(r)}\n   arrêt : ${issues(a)}\n   état : ${resume(await uneAnalyse(id))}\n   destruction : ${issues(d)}`;
});
await cas("M arrêt dans la file, l'autre analyse continue", async () => {
  const demander = async (qui, outil) =>
    (await api(qui, "POST", "/analyses", { copie_id: await copieDe(qui), outil, motif: "x" })).json.id;
  const premiere = await demander("ana", "hayabusa");
  const seconde = await demander("binta", "plaso");
  const arret = await api("binta", "POST", `/analyses/${seconde}/annulation`, { motif: "x" });
  while (!(await uneAnalyse(premiere)).finie_le) await attendre(1000);
  return `arrêt ${arret.code} ; attente : ${resume(await uneAnalyse(seconde))} ; en cours : ${resume(await uneAnalyse(premiere))}`;
});
await cas("M arrêt d'une analyse finie, puis par une personne sans accès", async () => {
  const finie = (await api("ana", "GET", `/analyses?affaire=${m}`)).json.find((l) => l.etat === "terminee");
  const r = [await api("ana", "POST", `/analyses/${finie.id}/annulation`, { motif: "x" })];
  for (const qui of ["exter", "gael", "aude"]) r.push(await api(qui, "POST", `/analyses/${finie.id}/annulation`, { motif: "x" }));
  return r.map(dire).join(" ; ");
});
await cas("M chaque écran suit l'autre analyste", async () => {
  for (const n of ["ana", "binta"]) {
    await gens[n].page.goto(`${URL_SITE}/#${m}`);
    await gens[n].page.reload();
    await ecran(gens[n].page, "Journal").click();
    await gens[n].page.locator(".chaine:not(.courte) li").first().waitFor();
  }
  const compter = (n) => gens[n].page.locator(".chaine:not(.courte) li").count();
  return `entrées vues : ana ${await compter("ana")}, binta ${await compter("binta")}`;
});
await cas("M registre intact (attendu : aucune anomalie)", async () => dire(await api("aude", "POST", "/controle?complet=true")));

await cas("Z erreurs du navigateur", async () => Object.values(gens).map((g) => `${g.nom} : ${[...new Set(g.erreurs)].join(" ; ") || "aucune"}`).join("\n   "));
await navigateur.close();
