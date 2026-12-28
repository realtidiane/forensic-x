import type { Ton } from "../composants";

export const ROLES = {
  responsable: "Ouvre et clôture les affaires, y donne accès",
  gardien: "Dépose et vérifie les preuves de ses affaires",
  analyste: "Analyse les copies de travail de ses affaires",
  auditeur: "Lit toutes les affaires et contrôle le registre",
  administrateur: "Gère les comptes et le système, sans ouvrir d'affaire",
} as const;
export type NomRole = keyof typeof ROLES;

export interface Compte {
  sujet: string;
  identifiant: string;
  prenom: string;
  nom: string;
  courriel: string;
  actif: boolean;
  cree_le: string | null;
  roles: NomRole[];
}
export interface CompteListe extends Compte {
  derniere_connexion: string | null;
  affaires: number | null;
}
export interface Session {
  id: string;
  sujet: string;
  identifiant: string;
  adresse: string;
  debut: string;
  derniere_activite: string;
}
export interface Connexion {
  sujet: string | null;
  reussie: boolean;
  identifiant: string | null;
  adresse: string | null;
  date_utc: string;
}
/** Un navigateur où le code à usage unique n'est plus demandé. */
export interface Appareil {
  id: string;
  nom: string;
  ajoute_le: string;
  expire_le: string;
}
export interface CompteDetail extends Compte {
  code_enregistre: boolean;
  /** Le plus récent d'abord. Plusieurs seulement si un changement n'est pas fini. */
  telephones: { id: string; nom: string | null; ajoute_le: string | null }[];
  mot_de_passe_change_le: string | null;
  appareils: Appareil[];
  bloque: boolean;
  echecs: number;
  sessions: Session[];
  connexions: Connexion[];
}
export interface Moteur {
  outil: string;
  vie: "pret" | "prepare" | "occupe" | "muet";
  en_attente: number;
  en_cours: number;
  terminees: number;
  echouees: number;
  annulees: number;
  plus_ancienne: string | null;
  derniere_fin: string | null;
}
export interface EtatSysteme {
  releve_le: string;
  pannes: Partial<Record<"registre" | "noyau" | "comptes", string>>;
  disques: { total: number | null; libre: number | null; contenu: string[] }[];
  registre: {
    ouvertes: number;
    cloturees: number;
    preuves: number;
    octets: number;
    copies: number;
    entrees: number;
    dernier_scelle: string | null;
    alerte: boolean;
    activite: { jour: string; nombre: number }[];
  } | null;
  moteurs: Moteur[] | null;
  comptes: {
    actifs: number;
    desactives: number;
    sans_role: number;
    par_role: Partial<Record<NomRole, number>>;
    sessions: number;
    echecs_24h: number;
    derniers_echecs: Connexion[];
  } | null;
  machine: { memoire_totale: number; memoire_disponible: number; charge: number; coeurs: number };
}
export interface EntreeCompte {
  sequence: number;
  acteur: string;
  action: string;
  motif: string;
  date_utc: string;
  details: Record<string, string | null>;
}
/** Ce que rend une action. Le mot de passe provisoire n'est montré qu'une fois. */
export interface Suite {
  avertissement: string | null;
  mot_de_passe?: string;
}
export const vies: Record<Moteur["vie"], [string, Ton]> = {
  pret: ["Prêt", "succes"],
  prepare: ["Se prépare, 15 min au plus", "vif"],
  occupe: ["Au travail", "vif"],
  muet: ["Ne répond pas", "incident"],
};
