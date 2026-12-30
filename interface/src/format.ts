const dateHeure = new Intl.DateTimeFormat("fr-SN", { dateStyle: "medium", timeStyle: "short" });
const jour = new Intl.DateTimeFormat("fr-SN", { dateStyle: "long", timeZone: "UTC" });

export const formaterDate = (iso: string) => dateHeure.format(new Date(iso));
/** Heure d'un constat : toujours en UTC et à la seconde, quel que soit le poste. */
const instantUtc = new Intl.DateTimeFormat("fr-SN", {
  dateStyle: "short",
  timeStyle: "medium",
  timeZone: "UTC",
});
export const formaterInstant = (iso: string) => {
  const date = new Date(iso);
  return Number.isNaN(date.getTime()) ? iso : instantUtc.format(date);
};
/** Une valeur relevée par un moteur, écrite telle quelle. */
export const texte = (valeur: unknown) => (valeur === null || valeur === undefined ? "" : String(valeur));
export const instant = (valeur: unknown) => (typeof valeur === "string" ? formaterInstant(valeur) : "");
export const formaterJour = (iso: string) => jour.format(new Date(iso));

export function formaterTaille(octets: number): string {
  const unites = [octets < 2 ? "octet" : "octets", "Ko", "Mo", "Go", "To"];
  let valeur = octets;
  let rang = 0;
  while (valeur >= 1000 && rang < unites.length - 1) {
    valeur /= 1000;
    rang += 1;
  }
  return `${valeur.toLocaleString("fr", { maximumFractionDigits: 1 })} ${unites[rang]}`;
}

/** L'écart d'une horloge, en mots : « en avance de 1 h 2 min ». */
export function formaterAvance(secondes: number): string {
  if (secondes === 0) return "à l'heure";
  let reste = Math.abs(secondes);
  const parties = ([["j", 86_400], ["h", 3600], ["min", 60], ["s", 1]] as const).flatMap(
    ([unite, taille]) => {
      const nombre = Math.floor(reste / taille);
      reste %= taille;
      return nombre ? [`${nombre.toLocaleString("fr")} ${unite}`] : [];
    },
  );
  return `en ${secondes > 0 ? "avance" : "retard"} de ${parties.join(" ")}`;
}

/** Un temps d'attente : « 42 s », « 3 min 07 s », « 2 h 05 min », « 4 j ». */
export function formaterAttente(secondes: number): string {
  const s = Math.max(0, Math.floor(secondes));
  const deux = (n: number) => String(n).padStart(2, "0");
  if (s < 60) return `${s} s`;
  if (s < 3600) return `${Math.floor(s / 60)} min ${deux(s % 60)} s`;
  if (s < 86_400) return `${Math.floor(s / 3600)} h ${deux(Math.floor((s % 3600) / 60))} min`;
  return `${Math.floor(s / 86_400)} j`;
}

/** Date telle que la chronologie la lit : « jj/mm/aaaa hh:mm:ss », en UTC. */
export function ecrireInstant(date: Date): string {
  const deux = (n: number) => String(n).padStart(2, "0");
  return (
    `${deux(date.getUTCDate())}/${deux(date.getUTCMonth() + 1)}/${String(date.getUTCFullYear()).padStart(4, "0")}` +
    ` ${deux(date.getUTCHours())}:${deux(date.getUTCMinutes())}:${deux(date.getUTCSeconds())}`
  );
}

const actions: Record<string, string> = {
  affaire_ouverte: "Affaire ouverte",
  affaire_exportee: "Affaire exportée",
  affaire_cloturee: "Affaire clôturée",
  membre_ajoute: "Accès donné",
  membre_retire: "Accès retiré",
  preuve_deposee: "Preuve déposée",
  preuve_verifiee: "Original vérifié",
  horloge_declaree: "Horloge déclarée",
  copie_creee: "Copie créée",
  copie_detruite: "Copie détruite",
  analyse_demandee: "Analyse demandée",
  annulation_demandee: "Annulation demandée",
  analyse_finie: "Analyse finie",
  lien_confirme: "Lien confirmé",
  lien_rejete: "Lien rejeté",
  phrase_ajoutee: "Phrase ajoutée au rapport",
  phrase_retiree: "Phrase retirée du rapport",
  rapport_valide: "Rapport validé",
  compte_cree: "Compte créé",
  compte_modifie: "Compte modifié",
  compte_desactive: "Compte désactivé",
  compte_reactive: "Compte réactivé",
  compte_reinitialise: "Accès réinitialisé",
  compte_deverrouille: "Compte débloqué",
  sessions_fermees: "Sessions fermées",
  appareils_retires: "Appareils de confiance retirés",
  appareils_oublies: "Appareils de confiance retirés par la personne",
  fiche_modifiee: "Informations changées par la personne",
  telephone_remplace: "Téléphone changé par la personne",
  administration_echouee: "Action non faite",
  incident_empreinte: "Incident : empreinte différente",
  incident_integrite: "Incident : original altéré",
};

export const nommerAction = (code: string) => actions[code] ?? code;

/** Lit une date tapée en « jj/mm/aaaa hh:mm:ss », toujours en UTC ; l'heure est facultative.
 * `fin` : une date moins précise couvre toute sa durée, donc s'arrête au début de la suivante.
 * Rend undefined si la date n'existe pas. */
export function lireInstant(saisie: string, fin = false): string | undefined {
  const m = /^(\d{1,2})\/(\d{1,2})\/(\d{4})(?:[ ,]+(\d{1,2}):(\d{2})(?::(\d{2}))?)?$/.exec(saisie.trim());
  if (!m) return undefined;
  const [jour = 0, mois = 0, annee = 0, heure = 0, minute = 0, seconde = 0] = m
    .slice(1)
    .map((x) => Number(x ?? 0));
  const date = new Date(0);
  date.setUTCFullYear(annee, mois - 1, jour);
  date.setUTCHours(heure, minute, seconde);
  // JavaScript reporte un 31/02 au mois suivant : la date relue doit être celle qui a été tapée.
  if (
    date.getUTCDate() !== jour || date.getUTCMonth() !== mois - 1 ||
    date.getUTCHours() !== heure || date.getUTCMinutes() !== minute
  )
    return undefined;
  if (fin) date.setTime(date.getTime() + (m[6] ? 1 : m[4] ? 60 : 86_400) * 1000);
  return date.toISOString();
}

/** Pour chercher sans se soucier des accents ni des majuscules. */
export const simplifier = (t: string) => t.normalize("NFD").replace(/\p{M}/gu, "").toLowerCase();

/** Un guillemet ne reste jamais seul en fin ou en début de ligne. */
export const insecables = (t: string) => t.replaceAll("« ", "«\u00a0").replaceAll(" »", "\u00a0»");
