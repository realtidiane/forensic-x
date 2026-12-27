// Photographie l'écran de démarrage, sans Windows : node ecrans.mjs DOSSIER_DE_L_APPLICATION SORTIE
import { createRequire } from "node:module";
import { pathToFileURL } from "node:url";
const { chromium } = createRequire(import.meta.url)("playwright");
const [application, sortie] = process.argv.slice(2);
const etats = {
  services: [{ etat: "etape", etape: 0, detail: "" }, { etat: "etape", etape: 1, detail: "14 sur 17" }],
  arretee: [{ etat: "blocage", arretee: true, titre: "FORENSIC-X est arrêté", conseil: "Quelqu'un l'a arrêté, ou une opération est en cours : sauvegarde, restauration, changement de serveur. Si vous l'avez déplacé sur un autre serveur, ne le relancez pas ici.", detail: "Services arrêtés : administration, base-comptes, base-noyau, base-registre, comptes, extraction, hayabusa, noyau, passerelle, plaso, programme, registre, sleuthkit, suricata, volatility, web, zeek" }],
  blocage: [{ etat: "blocage", arretee: false, titre: "Docker Desktop ne démarre pas", conseil: "Ouvrez Docker Desktop : il affiche peut-être un message à valider. Puis réessayez.", detail: "" }],
};
const navigateur = await chromium.launch({ args: ["--allow-file-access-from-files"] });
let defauts = 0;
for (const theme of ["dark", "light"])
  for (const [nom, messages] of Object.entries(etats))
    for (const [largeur, hauteur] of [[1366, 700], [900, 530]]) {
      const page = await navigateur.newPage({ viewport: { width: largeur, height: hauteur }, colorScheme: theme, bypassCSP: true });
      page.on("pageerror", (e) => { console.error(e); defauts++; });
      await page.addInitScript(() => {
        window.envoyes = [];
        const w = new EventTarget();
        w.postMessage = (m) => window.envoyes.push(m);
        window.chrome = { webview: w };
      });
      await page.goto(pathToFileURL(`${application}/page/demarrage.html`).href);
      for (const m of messages)
        await page.evaluate((data) => chrome.webview.dispatchEvent(new MessageEvent("message", { data })), m);
      await page.evaluate(() => document.fonts.ready);
      if (await page.evaluate(() => document.documentElement.scrollWidth > innerWidth || document.documentElement.scrollHeight > innerHeight)) {
        console.error(`déborde : ${nom} ${theme} ${largeur}`); defauts++;
      }
      await page.screenshot({ path: `${sortie}/${nom}-${theme}-${largeur}.png` });
      if (nom === "arretee") {
        await page.click("#action");
        if ((await page.evaluate(() => envoyes.join())) !== "pret,relancer") { console.error("bouton muet"); defauts++; }
      }
      await page.close();
    }
await navigateur.close();
process.exit(defauts ? 1 : 0);
