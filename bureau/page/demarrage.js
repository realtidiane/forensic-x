// L'écran de démarrage. L'application envoie un état ; la page le montre et renvoie le choix de la personne.
const $ = (id) => document.getElementById(id);
const lignes = [...document.querySelectorAll("#etapes li")];
const attente = $("conseil").textContent;
let courante = -1;
let debut = 0;
let precision = "";

function duree() {
  const s = Math.floor((performance.now() - debut) / 1000);
  return s < 60 ? `${s} s` : `${Math.floor(s / 60)} min ${String(s % 60).padStart(2, "0")} s`;
}

// Le temps écoulé est la seule mesure vraie : aucun pourcentage n'est affiché.
function compter() {
  if (courante >= 0) lignes[courante].querySelector("small").textContent = [precision, duree()].filter(Boolean).join(", ");
}

function montrer(m) {
  const blocage = m.etat === "blocage";
  document.body.classList.toggle("blocage", blocage && !m.arretee);
  $("titre").textContent = blocage ? m.titre : "Ouverture";
  $("conseil").textContent = blocage ? m.conseil : attente;
  $("etapes").hidden = blocage;
  $("detail").hidden = !(blocage && m.detail);
  $("detail").textContent = m.detail ?? "";
  const action = $("action");
  action.hidden = !blocage;
  if (blocage) {
    courante = -1;
    action.textContent = m.arretee ? "Démarrer FORENSIC-X" : "Réessayer";
    action.dataset.message = m.arretee ? "relancer" : "reessayer";
    action.disabled = false;
    action.focus();
    return;
  }
  if (m.etape !== courante) {
    courante = m.etape;
    debut = performance.now();
    lignes.forEach((l, i) => {
      l.className = i < courante ? "faite" : i === courante ? "encours" : "";
      l.ariaCurrent = i === courante ? "step" : null;
      if (i !== courante) l.querySelector("small").textContent = i < courante ? "prêt" : "";
    });
  }
  precision = m.detail;
  compter();
}

$("action").addEventListener("click", (e) => {
  e.target.disabled = true;
  chrome.webview.postMessage(e.target.dataset.message);
});
chrome.webview.addEventListener("message", (e) => montrer(e.data));
setInterval(compter, 1000);
chrome.webview.postMessage("pret");
