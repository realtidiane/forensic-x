const dateHeure = new Intl.DateTimeFormat("fr-SN", { dateStyle: "medium", timeStyle: "short" });
const jour = new Intl.DateTimeFormat("fr-SN", { dateStyle: "long", timeZone: "UTC" });

export const formaterDate = (iso: string) => dateHeure.format(new Date(iso));
export const formaterJour = (iso: string) => jour.format(new Date(iso));

export function formaterTaille(octets: number): string {
  const unites = ["octets", "Ko", "Mo", "Go", "To"];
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
  affaire_cloturee: "Affaire clôturée",
  membre_ajoute: "Accès donné",
  membre_retire: "Accès retiré",
  preuve_deposee: "Preuve déposée",
  preuve_verifiee: "Original vérifié",
  copie_creee: "Copie créée",
  copie_detruite: "Copie détruite",
  incident_empreinte: "Incident : empreinte différente",
  incident_integrite: "Incident : original altéré",
};

export const nommerAction = (code: string) => actions[code] ?? code;
