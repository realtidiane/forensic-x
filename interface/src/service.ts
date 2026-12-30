import Keycloak from "keycloak-js";

export type Role = "gardien" | "analyste" | "responsable" | "auditeur" | "administrateur";

export interface Moi {
  identifiant: string;
  nom: string;
  sujet: string;
  roles: Role[];
  alerte: boolean;
}

export interface Personne {
  sujet: string;
  identifiant: string;
  nom: string;
}

export interface ResumeAffaire {
  id: string;
  reference: string;
  intitule: string;
  responsable: string;
  statut: "ouverte" | "cloturee";
  creee_le: string;
  preuves: number;
}

export interface Preuve {
  id: string;
  nom: string;
  nature: string;
  sha256: string;
  taille: number;
  remettant: string;
  lieu: string;
  recue_le: string;
  methode: string;
  motif: string;
  autorisation: string;
  conserver_jusqu_au: string;
  deposee_le: string;
  /** La preuve dont celle-ci a été extraite. */
  origine_id: string | null;
  /** Avance déclarée de l'horloge de la machine, en secondes. Négative : elle retarde. */
  avance_s: number;
}

export interface Copie {
  id: string;
  preuve_id: string;
  emplacement: string;
  creee_le: string;
  detruite_le: string | null;
}

export interface Affaire extends Omit<ResumeAffaire, "preuves"> {
  preuves: Preuve[];
  copies: Copie[];
  membres: Personne[];
}

export interface Entree {
  sequence: number;
  date_utc: string;
  acteur: string;
  action: string;
  motif: string;
  preuve_id: string | null;
  details: Record<string, unknown>;
  empreinte: string;
}

export type TypeReseau =
  | "echange_web"
  | "nom_demande"
  | "session_tls"
  | "certificat"
  | "fichier"
  | "echange"
  | "flux";
export type TypeConstat =
  | "processus"
  | "connexion"
  | "systeme"
  | "alerte"
  | "evenement"
  | "partition"
  | "fichier_disque"
  | "modification_fichier"
  | "machine"
  | "adresse_externe"
  | "zone_executable"
  | "journal_windows"
  | "changement_fichier"
  | "tache_planifiee"
  | "visite_web"
  | "telechargement_web"
  | "execution_programme"
  | "demarrage_automatique"
  | "service_windows"
  | "compte_windows"
  | "peripherique_usb"
  | "saisie_windows"
  | "reglage_windows"
  | "requete_web"
  | "visiteur_web"
  | "journal_web"
  | "programme_examine"
  | "regle_yara"
  | "capacite"
  | "texte_programme"
  | "fichier_extrait"
  | "document_extrait"
  | "programme_installe"
  | "fichier_ouvert"
  | "courriel"
  | "document"
  | "message"
  | "appel"
  | "contact"
  | "fichier_en_ligne"
  | "corbeille"
  | "fichier_indexe"
  | TypeReseau;

export interface Analyse {
  id: string;
  preuve_id: string;
  copie_id: string;
  outil: string;
  motif: string;
  demandee_le: string;
  etat: "en_attente" | "en_cours" | "terminee" | "partielle" | "echouee" | "annulee";
  message: string;
  finie_le: string | null;
  annulee_le: string | null;
  version: string;
  sha256_manifeste: string | null;
  constats: Partial<Record<TypeConstat, number>> | null;
}

/** L'état des analyses dans toutes les affaires de la personne. */
export interface Activite {
  affaires: {
    affaire_id: string;
    analyses: number;
    en_cours: number;
    echouees: number;
    constats: number;
    alertes: Record<string, number>;
    /** Les analyses finies qui cherchent des alertes. Zéro : personne n'en a cherché. */
    cherchees: number;
    derniere: string;
  }[];
  recentes: (Omit<Analyse, "copie_id" | "motif" | "version" | "sha256_manifeste"> & {
    affaire_id: string;
    gravites: Record<string, number> | null;
  })[];
}

/** Quand chaque moteur a travaillé ces derniers jours, dans les affaires de la personne. */
export interface Operations {
  maintenant: string;
  jours: number;
  moteurs: { outil: string; vie: "pret" | "prepare" | "occupe" | "muet" }[];
  operations: {
    id: string;
    affaire_id: string;
    preuve_id: string;
    outil: string;
    etat: Analyse["etat"];
    demandee_le: string;
    finie_le: string | null;
    /** Le vrai travail du moteur, attente exclue. Vide tant qu'il attend, ou s'il ne l'a pas dit. */
    debut: string | null;
    fin: string | null;
  }[];
}

/** Les dernières preuves et les derniers gestes de toutes les affaires de la personne. */
export interface ActiviteDuRegistre {
  preuves: (Pick<Preuve, "id" | "nom" | "nature" | "sha256" | "taille" | "deposee_le"> & {
    affaire_id: string;
  })[];
  gestes: (Pick<Entree, "sequence" | "acteur" | "action" | "date_utc" | "preuve_id"> & {
    affaire_id: string;
  })[];
}

/** Nombre de constats par tranche égale de temps, entre `debut` et `fin`. */
export interface Densite {
  total: number;
  /** Constats hors de la période rendue. */
  hors: number;
  debut: string | null;
  fin: string | null;
  sources: { outil: string; nombres: number[]; graves: number[] }[];
}

export interface Constat {
  numero: number;
  date: string | null;
  type_date: string | null;
  sources: { fichier: string; ligne: number }[];
  donnees: Record<string, string | number | boolean | null>;
}

export interface ConstatDate extends Constat {
  analyse_id: string;
  preuve_id: string;
  outil: string;
  type: TypeConstat;
  /** Tient compte de l'horloge déclarée pour la preuve. */
  date: string | null;
  date_origine: string | null;
}

/** Une vérification proposée par une règle fixe. Elle n'entre pas dans le rapport. */
export interface Piste {
  code: string;
  verifier: string;
  raison: string;
  constats: ConstatDate[];
}

export type GenreLien = "adresse" | "domaine" | "programme" | "empreinte" | "compte" | "machine";
export type Decision = "confirme" | "rejete";

/** Un élément commun à deux preuves au moins. */
export interface Lien {
  genre: GenreLien;
  valeur: string;
  /** Pour une empreinte, les noms sous lesquels ce contenu a été vu. */
  noms: string[];
  propose: boolean;
  /** Empreinte de ce sur quoi le lien repose : un avis la cite. */
  sha256: string;
  appuis: string[];
  contraires: { code: string; jours?: number }[];
  sources: {
    analyse_id: string;
    preuve_id: string;
    outil: string;
    nombre: number;
    premiere: string | null;
    derniere: string | null;
    /** Le nom vient d'une mémoire, qui n'en garde que le début. */
    coupe: boolean;
  }[];
  avis: {
    decision: Decision;
    motif: string;
    acteur: string;
    date_utc: string;
    change: boolean;
  } | null;
}

export type Nature = "fait" | "interpretation";

/** Une phrase du rapport. Elle n'existe que dans le journal. */
export interface Phrase {
  id: string;
  nature: Nature;
  texte: string;
  constats: ConstatDate[];
  acteur: string;
  date_utc: string;
  /** Un constat cité a disparu ou n'est plus le même. */
  change: boolean;
  /** Valeurs de la phrase qu'aucun constat cité ne contient. */
  absentes: string[];
}

export interface RapportValide {
  id: string;
  numero: number;
  valide_le: string;
  sha256: string;
}

export interface ResumeAlertes {
  gravites: { gravite: string; nombre: number }[];
  machines: { machine: string; nombre: number }[];
  regles: {
    regle: string;
    gravite: string;
    nombre: number;
    machines: number;
    premiere: string | null;
    derniere: string | null;
  }[];
}

export interface Anomalie {
  code: string;
  message: string;
}

export const keycloak = new Keycloak({
  url: window.location.origin,
  realm: "forensicx",
  clientId: "forensicx-interface",
});

/** Rouvre au tableau de bord : la personne suivante n'a pas forcément accès à la page quittée. */
export const deconnecter = () => keycloak.logout({ redirectUri: `${window.location.origin}/` });

/** Ce que la page de connexion répond après un changement de mot de passe ou de téléphone. */
interface Retour {
  statut: "success" | "cancelled" | "error";
  action?: string;
}
let retour: Retour | undefined;
keycloak.onActionUpdate = (statut, action) => {
  retour = { statut, action };
};
/** Se lit une seule fois : revenir sur l'écran ne répète pas l'annonce. */
export function prendreRetour(): Retour | undefined {
  const lu = retour;
  retour = undefined;
  return lu;
}

async function jeton(): Promise<string> {
  try {
    await keycloak.updateToken(30);
  } catch {
    await keycloak.login();
  }
  return keycloak.token ?? "";
}

function messageErreur(statut: number, corps: string): string {
  try {
    const detail: unknown = JSON.parse(corps).detail;
    if (typeof detail === "string") return detail;
    if (Array.isArray(detail))
      return `Champ refusé : ${detail.map((d) => d.loc?.at(-1)).join(", ")}.`;
  } catch {
    // La réponse ne vient pas de l'API : le statut suffit.
  }
  return `Le service ne répond pas correctement (code ${statut}). Réessayez dans un instant.`;
}

/** Une mise à jour coupe le service quelques secondes : une lecture attend son retour. Une action
 * n'est jamais renvoyée seule, car le service a pu la faire avant la coupure. */
async function joindre(adresse: string, options: RequestInit): Promise<Response> {
  const lecture = options.method === "GET";
  for (let reste = lecture ? 4 : 0; ; reste--) {
    try {
      return await fetch(adresse, options);
    } catch {
      if (reste === 0)
        throw new Error(
          lecture
            ? "Le service est injoignable. Rechargez la page dans un instant."
            : "Le service a été coupé pendant l'action. Rechargez la page et regardez si elle a été faite avant de recommencer.",
        );
      await new Promise((suite) => setTimeout(suite, 3000));
    }
  }
}

async function demander(methode: string, chemin: string, corps?: unknown): Promise<Response> {
  const reponse = await joindre(`/api${chemin}`, {
    method: methode,
    headers: {
      Authorization: `Bearer ${await jeton()}`,
      ...(corps === undefined ? {} : { "Content-Type": "application/json" }),
    },
    body: corps === undefined ? undefined : JSON.stringify(corps),
  });
  if (!reponse.ok) throw new Error(messageErreur(reponse.status, await reponse.text()));
  return reponse;
}

export async function appeler<T>(methode: string, chemin: string, corps?: unknown): Promise<T> {
  const texte = await (await demander(methode, chemin, corps)).text();
  return (texte ? JSON.parse(texte) : undefined) as T;
}

/** Demande un fichier au service, puis le remet au navigateur comme un téléchargement. */
export async function telecharger(chemin: string, corps?: unknown): Promise<void> {
  const reponse = await demander(corps === undefined ? "GET" : "POST", chemin, corps);
  const nom = /filename="([^"]+)"/.exec(reponse.headers.get("Content-Disposition") ?? "")?.[1];
  const adresse = URL.createObjectURL(await reponse.blob());
  const lien = document.createElement("a");
  lien.href = adresse;
  lien.download = nom ?? "export.zip";
  lien.click();
  setTimeout(() => URL.revokeObjectURL(adresse), 60_000);
}

/** Envoie un fichier sans le charger en mémoire. fetch n'indique pas la progression d'un envoi. */
export async function envoyer(
  chemin: string,
  fichier: File,
  progression: (part: number) => void,
): Promise<{ id: string; avertissement: string | null }> {
  const acces = await jeton();
  return new Promise((resoudre, rejeter) => {
    const requete = new XMLHttpRequest();
    requete.open("PUT", `/api${chemin}`);
    requete.setRequestHeader("Authorization", `Bearer ${acces}`);
    requete.setRequestHeader("Content-Type", "application/octet-stream");
    requete.upload.onprogress = (e) => progression(e.loaded / Math.max(e.total, 1));
    requete.onload = () =>
      requete.status < 300
        ? resoudre(JSON.parse(requete.responseText))
        : rejeter(new Error(messageErreur(requete.status, requete.responseText)));
    requete.onerror = () =>
      rejeter(new Error("Envoi interrompu. Aucune preuve n'a été enregistrée : recommencez."));
    requete.send(fichier);
  });
}
