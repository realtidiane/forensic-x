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
const grille = { etat: "installer", reserves: "", erreur: "", reprise: false, cles: "" };
Object.assign(etats, {
  windows: [{ etat: "blocage", arretee: false, windows: true, titre: "Windows doit être préparé", conseil: "FORENSIC-X utilise un composant gratuit de Windows, WSL. Windows va demander l'accord d'un administrateur, puis le télécharger chez Microsoft. Redémarrez ensuite le PC et rouvrez FORENSIC-X.", detail: "" }],
  installer: [{ ...grille, reserves: "Il reste 12 Go sur ce disque. Prévoyez 30 Go, et la place de vos preuves. FORENSIC-X disposera de 6,1 Go de mémoire sur ce PC. Il en faut 8 pour analyser." }],
  refus: [grille, { ...grille, erreur: "L'identifiant a de 3 à 40 caractères : lettres minuscules sans accent, chiffres, point ou tiret." }],
  reprise: [{ ...grille, reprise: true }],
  ancien: [{ ...grille, cles: "forensicx-cles-ancien-pc-du-laboratoire.tar" }],
  installation: [{ etat: "installation", etape: 0, detail: "" }, { etat: "installation", etape: 1, detail: "4 sur 14" }],
  compte: [{ etat: "compte", identifiant: "awa.admin", motDePasse: "x7Kq-2mP_vT9wLrA", erreur: "", sansTables: true }],
  cles: [{ etat: "compte", identifiant: "awa.admin", motDePasse: "x7Kq-2mP_vT9wLrA", erreur: "Les clés n'ont pas pu être copiées. Choisissez un autre dossier, puis réessayez. L'accès au chemin d'accès « E:\\forensicx-cles.tar » est refusé." }],
});
const gestes = {
  ancien: [["#choisir"], "choisir-cles"],
  arretee: [["#action"], "relancer"],
  windows: [["#windows", "#action"], "windows,reessayer"],
  reprise: [["#lancer"], 'installer:{"symboles":false}'],
  compte: [["#cles"], "cles"],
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
      if (nom === "installer") {
        await page.click("#lancer");
        for (const [champ, valeur] of [["prenom", "Awa"], ["nom", "N\"Diaye"], ["identifiant", "awa.admin"], ["courriel", "awa@exemple.sn"]])
          await page.fill(`[name=${champ}]`, valeur);
      }
      const [boutons, attendu] = gestes[nom] ?? (nom === "installer"
        ? [["#lancer"], 'installer:{"prenom":"Awa","nom":"N\\"Diaye","identifiant":"awa.admin","courriel":"awa@exemple.sn","symboles":true}'] : [[], ""]);
      for (const b of boutons) await page.click(b);
      const recu = (await page.evaluate(() => envoyes)).slice(1).join();
      if (recu !== attendu) { console.error(`${nom} : reçu ${recu}`); defauts++; }
      await page.close();
    }
await navigateur.close();
process.exit(defauts ? 1 : 0);
