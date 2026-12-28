// La fenêtre Linux : l'écran de démarrage, puis l'interface de la plateforme, sans rien y changer. Ce qui démarre et
// installe la plateforme est dans coeur (Coeur.csproj), commun avec Windows.
const { app, BrowserWindow, dialog, ipcMain, Menu, nativeTheme, net, powerSaveBlocker, protocol, screen, session } = require("electron");
const { spawn } = require("node:child_process");
const { X509Certificate } = require("node:crypto");
const fs = require("node:fs");
const path = require("node:path");
const { pathToFileURL } = require("node:url");
const readline = require("node:readline");
const { productName: nom, adresse } = require("../package.json");

const ACCUEIL = "demarrage://page/demarrage.html";
const PLATEFORME = new URL(adresse).origin;
const donnees = path.join(app.getPath("appData"), nom);
const place = path.join(donnees, "fenetre.json");

let fenetre;
let etat = null;
let racine = null;
let surPlateforme = false;
let ouverte = 0;
let action = null; // le coeur en marche, un seul à la fois
let installe = false;
let compte = null;
let cles = null;

process.umask(0o077); // un export contient des preuves : lisible par la personne seule
app.setName(nom);
fs.mkdirSync(donnees, { recursive: true, mode: 0o700 });
app.setPath("userData", donnees);
app.commandLine.appendSwitch("disable-background-networking");
app.commandLine.appendSwitch("disable-component-update");
protocol.registerSchemesAsPrivileged([{ scheme: "demarrage", privileges: { standard: true, secure: true } }]);
Menu.setApplicationMenu(null); // ni rechargement, ni outils de développement au clavier

if (!app.requestSingleInstanceLock()) app.quit();
else {
  app.on("second-instance", () => {
    if (!fenetre) return;
    if (fenetre.isMinimized()) fenetre.restore();
    fenetre.focus();
  });
  app.on("window-all-closed", () => app.quit());
  app.whenReady().then(ouvrir);
}

/** Lance le coeur et montre chaque état qu'il écrit. Rend son code de fin. */
function coeur(args, entree = "") {
  return new Promise((fini) => {
    const p = spawn(path.join(__dirname, "../coeur/coeur"), [donnees, ...args], { stdio: ["pipe", "pipe", "inherit"] });
    action = p;
    p.stdin.on("error", () => {}); // il s'est arrêté sans lire : son code le dira
    p.stdin.end(entree);
    readline.createInterface({ input: p.stdout }).on("line", (ligne) => recevoir(JSON.parse(ligne)));
    p.on("error", (e) => dire({ etat: "blocage", titre: "FORENSIC-X est mal installé", conseil: "Réinstallez-le.", detail: e.message }));
    p.on("close", (code) => {
      action = null;
      fini(code);
    });
  });
}

function recevoir(m) {
  if (m.etat === "ouvrir") {
    racine = new X509Certificate(m.racine);
    session.defaultSession.setCertificateVerifyProc(verifierCertificat);
    surPlateforme = true;
    ouverte = Date.now();
    fenetre.loadURL(PLATEFORME + "/").catch(() => {}); // suivi par « did-fail-load »
    return;
  }
  if (m.etat === "compte") {
    compte = m;
    cles = null;
  }
  if (m.etat === "installer") m.cles = cles ? path.basename(cles) : "";
  dire(m);
}

/** Montre un état sur l'écran de démarrage, en l'ouvrant s'il ne l'est pas encore. */
function dire(m) {
  etat = m;
  if (!fenetre || fenetre.isDestroyed()) return;
  if (fenetre.webContents.getURL() === ACCUEIL) fenetre.webContents.send("etat", m);
}

async function demarrer(relancer = false) {
  if (action) return;
  if (surPlateforme || !etat) {
    surPlateforme = false;
    etat = { etat: "etape", etape: 0, detail: "" };
    fenetre.loadURL(ACCUEIL).catch(() => {});
  }
  await coeur([relancer ? "relancer" : "demarrer"]);
}

async function installer(champs) {
  if (action) return;
  installe = true;
  // Le PC ne doit pas se mettre en veille au milieu ; l'écran, lui, peut s'éteindre.
  const veille = powerSaveBlocker.start("prevent-app-suspension");
  await coeur(["installer"], JSON.stringify({ ...champs, cles }));
  powerSaveBlocker.stop(veille);
  installe = false;
}

async function choisirCles() {
  const { filePaths } = await dialog.showOpenDialog(fenetre, {
    title: "Copie des clés d'une ancienne installation de FORENSIC-X", filters: [{ name: "Archive", extensions: ["tar"] }],
  });
  if (action) return;
  cles = filePaths[0] ?? null;
  const bonnes = !cles || (await coeur(["verifier-cles", cles])) === 0;
  if (!bonnes) cles = null;
  recevoir({ etat: "installer", reserves: "", reprise: false,
    erreur: bonnes ? "" : "Ce fichier n'est pas une copie des clés de FORENSIC-X." });
}

async function copierCles() {
  if (!compte || action) return;
  const montre = compte;
  const { filePath } = await dialog.showSaveDialog(fenetre, {
    title: "Copie des clés de FORENSIC-X", defaultPath: "forensicx-cles.tar", filters: [{ name: "Archive", extensions: ["tar"] }],
  });
  if (!filePath) return dire({ ...montre, erreur: "" });
  if ((await coeur(["copier-cles", filePath])) === 0) {
    compte = null;
    return demarrer();
  }
  // Le mot de passe provisoire n'est montré que sur cet écran : il y reste.
  dire({ ...montre, erreur: [etat.titre + ".", etat.conseil, etat.detail].filter(Boolean).join(" ") });
}

/** Accepte la passerelle de FORENSIC-X, reconnue à l'autorité qu'elle a créée, et elle seule. Chromium annonce une
 * autorité inconnue avant un nom faux ou une date passée : tout est donc revérifié ici. */
function verifierCertificat({ hostname, certificate }, repondre) {
  try {
    repondre(hostname === new URL(PLATEFORME).hostname && signe(certificate, hostname) ? 0 : -2);
  } catch {
    repondre(-2);
  }
}

function signe(certificat, hote) {
  const valable = (c) => Date.parse(c.validFrom) <= Date.now() && Date.now() <= Date.parse(c.validTo);
  let c = new X509Certificate(certificat.data);
  if (!c.checkHost(hote) || !valable(racine)) return false;
  for (let reste = 4; reste > 0 && valable(c); reste--) {
    if (c.checkIssued(racine) && c.verify(racine.publicKey)) return true;
    certificat = certificat.issuerCert;
    if (!certificat) return false;
    const autorite = new X509Certificate(certificat.data);
    if (!autorite.ca || !c.checkIssued(autorite) || !c.verify(autorite.publicKey)) return false;
    c = autorite;
  }
  return false;
}

function ouvrir() {
  protocol.handle("demarrage", (demande) => {
    const fichier = path.basename(new URL(demande.url).pathname);
    return net.fetch(pathToFileURL(path.join(__dirname, "../page", fichier)).href);
  });
  const s = session.defaultSession;
  // Seul droit donné : copier un texte, comme le mot de passe provisoire d'un compte.
  s.setPermissionRequestHandler((_, droit, repondre) => repondre(droit === "clipboard-sanitized-write"));
  s.setPermissionCheckHandler((_, droit) => droit === "clipboard-sanitized-write");

  fenetre = new BrowserWindow({
    ...reprendrePlace(), minWidth: 900, minHeight: 560, title: nom, icon: path.join(__dirname, "../icone.png"),
    backgroundColor: nativeTheme.shouldUseDarkColors ? "#0a0b0d" : "#e9edef",
    webPreferences: { preload: path.join(__dirname, "pont.js"), spellcheck: false, devTools: false },
  });
  if (lirePlace()?.maximisee ?? true) fenetre.maximize();
  const web = fenetre.webContents;
  web.setWindowOpenHandler(() => ({ action: "deny" }));
  // La fenêtre ne montre que la plateforme, jamais une page venue d'ailleurs.
  const filtrer = (e) => {
    const permis = surPlateforme ? URL.parse(e.url)?.origin === PLATEFORME : e.url === ACCUEIL;
    if (!permis) e.preventDefault();
  };
  web.on("will-frame-navigate", filtrer);
  web.on("will-redirect", filtrer);
  web.on("did-fail-load", (_, code, erreur, __, principale) => {
    if (!principale || !surPlateforme || code === -3 || code === -21) return; // -3 : remplacée par une autre page
    // La plateforme s'est arrêtée pendant l'utilisation : l'écran de démarrage reprend la main.
    if (Date.now() - ouverte > 10_000) return demarrer();
    surPlateforme = false;
    dire({ etat: "blocage", titre: "FORENSIC-X ne répond plus",
      conseil: "Il répondait à l'instant. Attendez une minute, puis réessayez.", detail: erreur });
    fenetre.loadURL(ACCUEIL).catch(() => {});
  });
  // Quand Docker crée un réseau, Chromium coupe toutes ses connexions, même locales (-21) : la page qui s'ouvrait est à
  // reprendre. Une page déjà ouverte n'est pas rechargée, elle peut contenir une saisie.
  let reprise;
  s.webRequest.onErrorOccurred({ urls: [PLATEFORME + "/*"] }, ({ error, resourceType }) => {
    if (error !== "net::ERR_NETWORK_CHANGED" || !["mainFrame", "script", "stylesheet"].includes(resourceType)) return;
    if (resourceType !== "mainFrame" && !web.isLoadingMainFrame()) return;
    clearTimeout(reprise);
    reprise = setTimeout(() => fenetre && surPlateforme && web.reload(), 500);
  });
  web.on("render-process-gone", (_, { reason }) => reason !== "clean-exit" && web.reload());
  // La page retient la fermeture quand un dépôt de preuve est en cours.
  web.on("will-prevent-unload", (e) => {
    if (confirmer("Un dépôt de preuve est en cours. Fermer maintenant l'interrompt.")) e.preventDefault();
  });
  fenetre.on("page-title-updated", (e) => e.preventDefault());
  fenetre.on("close", (e) => {
    if (installe && !confirmer("L'installation n'est pas finie. Elle reprendra à la prochaine ouverture.")) return e.preventDefault();
    retenirPlace();
  });
  fenetre.on("closed", () => {
    fenetre = null;
    action?.kill();
  });
  demarrer();
}

function confirmer(texte) {
  return dialog.showMessageBoxSync(fenetre, {
    type: "warning", title: nom, message: texte, detail: "Fermer quand même ?", buttons: ["Fermer", "Rester"], defaultId: 1, cancelId: 1,
  }) === 0;
}

const gestes = {
  pret: () => etat && fenetre.webContents.send("etat", etat),
  installer: (suite) => installer(JSON.parse(suite)),
  "choisir-cles": choisirCles,
  cles: copierCles,
  reessayer: () => demarrer(),
  relancer: () => demarrer(true),
};
ipcMain.on("message", (e, message) => {
  if (e.senderFrame?.url !== ACCUEIL || typeof message !== "string") return;
  const [geste, suite] = [message.split(":", 1)[0], message.slice(message.indexOf(":") + 1)];
  if (Object.hasOwn(gestes, geste)) gestes[geste](suite);
});

function lirePlace() {
  try {
    return JSON.parse(fs.readFileSync(place, "utf8"));
  } catch {
    return null;
  }
}

function reprendrePlace() {
  const p = lirePlace();
  // L'écran d'hier peut être débranché aujourd'hui.
  const visible = p && screen.getAllDisplays().some(({ workArea: a }) =>
    Math.min(a.x + a.width, p.x + p.width) - Math.max(a.x, p.x) > 200 && Math.min(a.y + a.height, p.y + p.height) - Math.max(a.y, p.y) > 200);
  if (visible) return { x: p.x, y: p.y, width: p.width, height: p.height };
  const { width, height } = screen.getPrimaryDisplay().workArea;
  return { width: Math.round(width * 0.83), height: Math.round(height * 0.83) };
}

function retenirPlace() {
  try {
    fs.writeFileSync(place, JSON.stringify({ ...fenetre.getNormalBounds(), maximisee: fenetre.isMaximized() }));
  } catch { /* sans importance */ }
}
