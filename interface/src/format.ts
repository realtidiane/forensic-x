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

const actions: Record<string, string> = {
  affaire_ouverte: "Affaire ouverte",
  affaire_exportee: "Affaire exportée",
  affaire_cloturee: "Affaire clôturée",
  membre_ajoute: "Accès donné",
  membre_retire: "Accès retiré",
  preuve_deposee: "Preuve déposée",
  preuve_verifiee: "Original vérifié",
  copie_creee: "Copie créée",
  copie_detruite: "Copie détruite",
  analyse_demandee: "Analyse demandée",
  analyse_finie: "Analyse finie",
  incident_empreinte: "Incident : empreinte différente",
  incident_integrite: "Incident : original altéré",
};

export const nommerAction = (code: string) => actions[code] ?? code;
