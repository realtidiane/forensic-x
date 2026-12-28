// L'écran de démarrage et d'installation. L'application envoie un état ; la page le montre et renvoie le choix de
// la personne.
const $ = (id) => document.getElementById(id);
const envoyer = (message) => chrome.webview.postMessage(message);
const suites = {
  etape: {
    titre: "Ouverture",
    conseil: "Après un redémarrage du PC, comptez une à trois minutes.",
    etapes: ["Moteur", "Services de la plateforme", "Page de connexion"],
  },
  installation: {
    titre: "Installation",
    conseil: "Comptez environ une heure, selon Internet et le PC. Gardez-le branché et cette fenêtre ouverte ; vous pouvez la réduire.",
    etapes: ["Préparation", "Programmes", "Services", "Tables de Windows", "Votre compte"],
  },
};
let lignes = [];
let suite = "";
let courante = -1;
let debut = 0;
let precision = "";

function duree() {
  const s = Math.floor((performance.now() - debut) / 1000);
  return s < 60 ? `${s} s` : `${Math.floor(s / 60)} min ${String(s % 60).padStart(2, "0")} s`;
}

// Le temps écoulé est la seule mesure vraie : aucun pourcentage n'est affiché.
function compter() {
  if (courante >= 0) lignes[courante].lastChild.textContent = [precision, duree()].filter(Boolean).join(", ");
}

function avis(id, texte) {
  $(id).hidden = !texte;
  $(id).textContent = texte ?? "";
}

function avancer(m) {
  if (suite !== m.etat) {
    suite = m.etat;
    courante = -1;
    lignes = suites[suite].etapes.map((nom) => {
      const ligne = document.createElement("li");
      const [texte, mesure] = [document.createElement("span"), document.createElement("small")];
      texte.textContent = nom;
      ligne.append(texte, mesure);
      return ligne;
    });
    $("etapes").replaceChildren(...lignes);
  }
  if (m.etape !== courante) {
    const avant = courante;
    courante = m.etape;
    debut = performance.now();
    lignes.forEach((l, i) => {
      l.className = i < courante ? "faite" : i === courante ? "encours" : "";
      l.ariaCurrent = i === courante ? "step" : null;
      if (i > courante) l.lastChild.textContent = "";
      else if (i < courante && i >= avant) l.lastChild.textContent = i > avant && avant >= 0 ? "passé" : "prêt";
    });
  }
  precision = m.detail;
  compter();
}

const ecrans = {
  blocage(m) {
    avis("detail", m.detail);
    $("choix").hidden = false;
    $("windows").hidden = !m.windows;
    $("windows").disabled = false;
    const action = $("action");
    action.textContent = m.arretee ? "Démarrer FORENSIC-X" : "Réessayer";
    action.dataset.message = m.arretee ? "relancer" : "reessayer";
    action.className = m.windows ? "second" : "";
    action.disabled = false;
    (m.windows ? $("windows") : action).focus();
    return m;
  },
  installer(m) {
    $("installer").hidden = false;
    $("champs").hidden = $("champs").inert = m.reprise;
    for (const champ of $("champs").querySelectorAll("input")) champ.disabled = m.reprise;
    $("reprises").firstChild.textContent = m.cles ? `Anciennes clés : ${m.cles}. ` : "Vous remplacez un PC ? ";
    $("choisir").textContent = m.cles ? "Changer ou retirer" : "Reprendre ses clés";
    avis("reserves", m.reserves);
    avis("erreur", m.erreur);
    $("lancer").textContent = m.reprise ? "Reprendre" : "Installer";
    $("lancer").disabled = false;
    if (!m.erreur && !$("installer").contains(document.activeElement)) $("installer").elements[m.reprise ? "lancer" : "prenom"].focus();
    return m.reprise
      ? { titre: "Installation à reprendre", conseil: "Elle s'est arrêtée avant la fin. Ce qui est fait n'est pas à refaire." }
      : { titre: "Installer FORENSIC-X", conseil: "Ce PC aura sa propre plateforme, avec ses comptes, ses preuves et ses clés. Voici le premier compte, celui de l'administrateur." };
  },
  compte(m) {
    $("compte").hidden = false;
    $("identifiant").textContent = m.identifiant;
    $("motdepasse").textContent = m.motDePasse;
    $("sans-tables").hidden = !m.sansTables;
    avis("erreur-cles", m.erreur);
    $("cles").disabled = false;
    return { titre: "FORENSIC-X est installé", conseil: "Il reste deux choses à garder." };
  },
};

function montrer(m) {
  const enMarche = m.etat in suites;
  for (const id of ["installer", "compte", "detail", "choix"]) $(id).hidden = true;
  $("etapes").hidden = !enMarche;
  document.body.classList.toggle("blocage", m.etat === "blocage" && !m.arretee);
  if (enMarche) avancer(m);
  else [suite, courante] = ["", -1];
  const { titre, conseil } = enMarche ? suites[m.etat] : ecrans[m.etat](m);
  $("titre").textContent = titre;
  $("conseil").textContent = conseil;
}

for (const id of ["action", "cles", "windows"])
  $(id).addEventListener("click", (e) => {
    e.target.disabled = true;
    envoyer(e.target.dataset.message ?? id);
  });
$("choisir").addEventListener("click", () => envoyer("choisir-cles"));
$("installer").addEventListener("submit", (e) => {
  e.preventDefault();
  $("lancer").disabled = true;
  const champs = Object.fromEntries(new FormData(e.target));
  envoyer("installer:" + JSON.stringify({ ...champs, symboles: "symboles" in champs }));
});
chrome.webview.addEventListener("message", (e) => montrer(e.data));
setInterval(compter, 1000);
envoyer("pret");
