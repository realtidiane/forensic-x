// Joue la version d'essai Linux, installée, dans une vraie fenêtre : xvfb-run node linux.mjs SORTIE (README.md, « Essais »).
// Seules les boîtes de dialogue du bureau sont remplacées.
import { execFile, execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, statSync, writeFileSync } from "node:fs";
import { createServer } from "node:https";
import { createRequire } from "node:module";
import { homedir, tmpdir } from "node:os";
import path from "node:path";
const { _electron } = createRequire(import.meta.url)("playwright");
const sortie = process.argv[2];
const programme = "/opt/FORENSIC-X-essai/forensicx-essai";
const donnees = path.join(process.env.XDG_CONFIG_HOME ?? path.join(homedir(), ".config"), "FORENSIC-X-essai");
const dossier = mkdtempSync(path.join(tmpdir(), "linux-"));
const cles = path.join(dossier, "cles.tar");
const docker = (...a) => execFileSync("docker", a, { encoding: "utf8", stdio: ["ignore", "pipe", "ignore"] }).trim();
const conteneurs = (...f) => docker("ps", "-q", ...f, "--filter", "label=com.docker.compose.project=forensicx-bureau-essai").split("\n").filter(Boolean);
let echecs = 0;
const verifier = (quoi, vrai) => {
  console.log(`${vrai ? "ok   " : "ÉCHEC"} ${quoi}`);
  if (!vrai) echecs++;
};

async function lancer(variables = {}) {
  const app = await _electron.launch({ executablePath: programme, args: [], env: { ...process.env, ...variables }, timeout: 30_000 });
  const page = await app.firstWindow();
  page.setDefaultTimeout(60_000);
  page.on("dialog", () => {}); // la fenêtre répond elle-même à « beforeunload »
  return { app, page };
}
const titre = (page, texte) => page.waitForFunction((t) => document.querySelector("#titre")?.textContent === t, texte);
const surPlateforme = (page) => page.waitForURL("https://localhost:18443/**");
const repondre = (app, valeur) => app.evaluate(({ dialog }, v) => {
  globalThis.questions = [];
  dialog.showOpenDialog = async () => ({ filePaths: v.ouvrir ? [v.ouvrir] : [] });
  dialog.showSaveDialog = async () => ({ filePath: v.enregistrer });
  dialog.showMessageBoxSync = (_, o) => (globalThis.questions.push(o.message), v.bouton ?? 1);
}, valeur);
const photo = (page, nom) => page.screenshot({ path: `${sortie}/${nom}.png` });

{ // Installation
  const { app, page } = await lancer();
  await titre(page, "Installer FORENSIC-X");
  await photo(page, "installer");
  const abime = path.join(dossier, "abime.tar");
  writeFileSync(abime, "rien");
  await repondre(app, { ouvrir: abime, enregistrer: "/absent/cles.tar" });
  await page.click("#choisir");
  await page.waitForSelector("#erreur:not([hidden])");
  verifier("fausse copie des clés refusée", (await page.textContent("#erreur")).includes("n'est pas une copie"));
  const remplir = async (v) => { for (const [n, x] of Object.entries(v)) await page.fill(`[name=${n}]`, x); };
  await remplir({ prenom: "Awa", nom: "N'Diaye \"É\" $HOME", identifiant: "A B", courriel: "awa@exemple.sn" });
  await page.click("#lancer");
  await page.waitForFunction(() => document.querySelector("#erreur").textContent.includes("identifiant"));
  verifier("identifiant refusé, les champs restent", (await page.inputValue("[name=prenom]")) === "Awa");
  await remplir({ identifiant: "awa.admin" });
  await page.click("#lancer");
  await titre(page, "Installation");
  await photo(page, "installation");
  await titre(page, "FORENSIC-X est installé");
  await photo(page, "compte");
  verifier("compte et mot de passe montrés", (await page.textContent("#identifiant")) === "awa.admin" && (await page.textContent("#motdepasse")) === "PREMIER");
  verifier("tables impossibles : c'est dit", await page.isVisible("#sans-tables"));
  await page.click("#cles");
  await page.waitForSelector("#erreur-cles:not([hidden])");
  verifier("copie impossible : le mot de passe reste à l'écran", (await page.textContent("#motdepasse")) === "PREMIER");
  await photo(page, "cles-refusees");
  await repondre(app, { enregistrer: cles });
  await page.click("#cles");
  await surPlateforme(page);
  verifier("clés copiées, lisibles par la personne seule", statSync(cles).size > 2048 && (statSync(cles).mode & 0o77) === 0);
  verifier("dossier de l'application fermé aux autres", (statSync(donnees).mode & 0o77) === 0);

  // La plateforme, dans la fenêtre
  verifier("la page n'a aucun lien avec l'application", await page.evaluate(() => !globalThis.chrome?.webview && typeof require === "undefined"));
  verifier("une autre adresse est refusée", await page.evaluate(async () => {
    location.href = "https://localhost:18444/";
    await new Promise((f) => setTimeout(f, 800));
    return true;
  }).catch(() => false) && page.url().startsWith("https://localhost:18443"));
  verifier("aucune fenêtre ouverte par la page", await page.evaluate(() => window.open("https://localhost:18443/") === null));

  // Fermeture pendant un dépôt
  await repondre(app, { bouton: 1 });
  await page.mouse.click(300, 300);
  await page.evaluate(() => { globalThis.retenir = (e) => e.preventDefault(); addEventListener("beforeunload", globalThis.retenir); });
  await app.evaluate(({ BrowserWindow }) => BrowserWindow.getAllWindows()[0].close());
  await page.waitForTimeout(1000);
  verifier("dépôt en cours : la fenêtre demande et reste", (await app.evaluate(() => globalThis.questions.length)) === 1 && !page.isClosed());
  await page.evaluate(() => removeEventListener("beforeunload", globalThis.retenir));

  // Second lancement
  const second = execFileSync(programme, { timeout: 15_000, stdio: "ignore" });
  verifier("second lancement : une seule fenêtre", second !== undefined && (await app.evaluate(({ BrowserWindow }) => BrowserWindow.getAllWindows().length)) === 1);

  // Arrêt pendant l'utilisation
  await page.waitForTimeout(10_000);
  docker("stop", ...conteneurs());
  await page.evaluate(() => location.reload()).catch(() => {});
  await titre(page, "FORENSIC-X est arrêté");
  await photo(page, "arretee");
  verifier("arrêtée : pas relancée sans accord", conteneurs().length === 0);
  await page.click("#action");
  await surPlateforme(page);
  verifier("relancée après accord", conteneurs().length === 2);

  // Docker crée des réseaux pendant que la page s'ouvre : Chromium coupe alors ses connexions, même locales.
  const reseaux = new Promise((f) => execFile("sh", ["-c", `for i in 1 2 3 4 5 6 7 8; do docker network create forensicx-bureau-essai-$i
    docker run --rm --network forensicx-bureau-essai-$i --entrypoint true "$0"; docker network rm forensicx-bureau-essai-$i; done`,
    docker("inspect", "-f", "{{.Image}}", conteneurs()[0])], f));
  const coupures = await app.evaluate(async ({ BrowserWindow }) => {
    const web = BrowserWindow.getAllWindows()[0].webContents;
    const n = { coupees: 0, depart: 0 };
    web.on("did-fail-load", (_, code) => code === -21 && n.coupees++);
    web.on("did-navigate", (_, url) => url.startsWith("demarrage:") && n.depart++);
    for (const fin = Date.now() + 20_000; Date.now() < fin && !n.depart;) {
      await web.session.closeAllConnections();
      if (!web.isLoading()) web.reload();
      await new Promise((f) => setTimeout(f, 30));
    }
    return n;
  });
  await reseaux;
  await page.waitForTimeout(2000);
  verifier(`réseau changé pendant l'ouverture (${coupures.coupees} fois) : la page se recharge`,
    coupures.coupees > 0 && coupures.depart === 0 && page.url().startsWith("https://localhost:18443"));
  await app.close();
}
{ // Conteneurs supprimés : les données restent
  docker("rm", "-f", ...conteneurs("-a"));
  const { app, page } = await lancer();
  await titre(page, "FORENSIC-X est arrêté");
  await photo(page, "conteneurs-supprimes");
  await page.click("#action");
  await surPlateforme(page);
  verifier("conteneurs supprimés : relancée sans réinstaller", conteneurs().length === 2);
  await app.close();
}
{ // Certificat perdu
  writeFileSync(path.join(donnees, "passerelle.crt"), "abîmé");
  const { app, page } = await lancer();
  await surPlateforme(page);
  verifier("certificat perdu : relu dans Docker", readFileSync(path.join(donnees, "passerelle.crt"), "utf8").includes("BEGIN CERTIFICATE"));
  await app.close();
}
{ // La plateforme déjà en marche s'ouvre sans Docker
  const { app, page } = await lancer({ DOCKER_HOST: "unix:///run/forensicx-absent.sock" });
  await surPlateforme(page);
  verifier("déjà en marche : s'ouvre sans interroger Docker", true);
  await app.close();
}
{ // Une autre autorité au même endroit : la fenêtre connaît l'ancienne, un imposteur prend le port
  docker("stop", ...conteneurs());
  execFileSync("openssl", ["req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-days", "2", "-subj", "/CN=localhost",
    "-addext", "subjectAltName=DNS:localhost", "-keyout", `${dossier}/i.txt`, "-out", `${dossier}/i.crt`], { stdio: "ignore" });
  let demandes = 0;
  const faux = createServer({ key: readFileSync(`${dossier}/i.txt`), cert: readFileSync(`${dossier}/i.crt`) }, (_, r) => r.end("imposteur"));
  faux.on("connection", () => demandes++);
  await new Promise((f) => faux.listen(18443, "127.0.0.1", f));
  const { app, page } = await lancer();
  await titre(page, "FORENSIC-X est arrêté");
  verifier("un imposteur sur le port est refusé au démarrage", demandes > 0);
  // La fenêtre elle-même refuse aussi, si l'imposteur arrive après le démarrage.
  const refus = await app.evaluate(async ({ BrowserWindow, session }) => {
    const f = new BrowserWindow({ show: false });
    const erreur = await f.loadURL("https://localhost:18443/").then(() => "", (e) => e.code);
    f.destroy();
    return erreur;
  });
  verifier(`page de l'imposteur refusée (${refus})`, refus.startsWith("ERR_CERT"));
  await app.close();
  faux.close();
  docker("start", ...conteneurs("-a"));
}
for (const [cas, quoi, attendu] of [["exit 1", "Docker arrêté", "Docker ne démarre pas"],
  ["echo 'permission denied while trying to connect' >&2; exit 1", "compte sans droit sur Docker", "Votre compte ne peut pas utiliser Docker"],
  ["echo '[name=rootless]'", "Docker sans droits", "Ce Docker est en mode « rootless »"]]) {
  writeFileSync(path.join(donnees, "passerelle.crt"), "");
  const faux = mkdtempSync(path.join(dossier, "bin-"));
  writeFileSync(`${faux}/docker`, `#!/bin/sh\n${cas}\n`, { mode: 0o755 });
  writeFileSync(`${faux}/systemctl`, "#!/bin/sh\necho 'Interactive authentication required.' >&2; exit 1\n", { mode: 0o755 });
  const { app, page } = await lancer({ PATH: `${faux}:${process.env.PATH}` });
  await titre(page, attendu);
  await photo(page, attendu.replace(/[^a-zA-Z]+/g, "-").toLowerCase());
  verifier(`${quoi} : le dit, avec quoi faire`, (await page.textContent("#conseil")).length > 40);
  await app.close();
}
console.log(echecs ? `${echecs} échec(s).` : "Tout est réussi.");
process.exit(echecs ? 1 : 0);
