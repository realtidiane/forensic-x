import type { ReactNode } from "react";
import { formaterTaille, instant, texte } from "./format";
import type { Constat, TypeConstat } from "./service";

type Donnees = Constat["donnees"];

/** Dans un tableau, le début suffit : le détail garde le texte entier. */
const EXTRAIT = 220;
const court = (valeur: unknown, max = EXTRAIT) => {
  const t = texte(valeur).replace(/\s+/g, " ").trim();
  return t.length > max ? `${t.slice(0, max)}…` : t;
};
const taille = (valeur: unknown) => (typeof valeur === "number" ? formaterTaille(valeur) : "");

/** Ce qui n'était plus visible sur l'ordinateur, et d'où on le tient. */
const Provenance = ({ donnees: d }: { donnees: Donnees }) => (
  <>
    {d.recupere === true && <small className="signal">Effacé, retrouvé dans une zone libre</small>}
    {d.efface === true && <small className="signal">Le fichier qui le porte est effacé</small>}
    {!!d.cliche_du && <small className="signal">Copie gardée par Windows le {instant(d.cliche_du)}</small>}
  </>
);

export const Courriel = ({ donnees: d }: { donnees: Donnees }) => (
  <>
    <span className="lignes">{texte(d.sujet) || "Sans objet"}</span>
    {!!d.texte && <small>{court(d.texte)}</small>}
    {!!d.pieces && <small>Pièces jointes : {texte(d.pieces).split("\n").join(", ")}</small>}
    <Provenance donnees={d} />
  </>
);

export const Correspondants = ({ donnees: d }: { donnees: Donnees }) => (
  <>
    {texte(d.de) || "Expéditeur inconnu"}
    <small>à {court(d.a) || "destinataire inconnu"}</small>
    {!!d.cc && <small>copie à {court(d.cc)}</small>}
    {!!d.cci && <small>copie cachée à {court(d.cci)}</small>}
  </>
);

export const Document = ({ donnees: d }: { donnees: Donnees }) => (
  <>
    <code>{texte(d.fichier)}</code>
    {!!d.remarque && <small className="signal">{texte(d.remarque)}</small>}
    {!!d.titre && <small>{texte(d.titre)}</small>}
    {!!d.texte && <small>{court(d.texte)}</small>}
    {!!d.chemin_origine && <small>Avant la corbeille : {texte(d.chemin_origine)}</small>}
    {!!d.courriel_sujet && <small>Joint au courriel « {texte(d.courriel_sujet)} »</small>}
    {d.efface === true && <small className="signal">Effacé</small>}
    {!!d.cliche_du && <small className="signal">Copie gardée par Windows le {instant(d.cliche_du)}</small>}
  </>
);

export const Message = ({ donnees: d }: { donnees: Donnees }) => (
  <>
    <span className="lignes">{texte(d.texte) || "Sans texte"}</span>
    <Provenance donnees={d} />
  </>
);

export const Correspondant = ({ donnees: d }: { donnees: Donnees }) => (
  <>
    {texte(d.nom) || texte(d.correspondant) || "Inconnu"}
    {!!d.nom && <small>{texte(d.correspondant)}</small>}
    <small>
      {[d.application, d.sens].filter(Boolean).map(texte).join(", ")}
      {typeof d.duree_s === "number" && `, ${d.duree_s.toLocaleString("fr")} s`}
    </small>
  </>
);

const Contact = ({ donnees: d }: { donnees: Donnees }) => (
  <>
    {texte(d.nom) || "Sans nom"}
    <Provenance donnees={d} />
  </>
);

export const FichierOuvert = ({ donnees: d }: { donnees: Donnees }) => (
  <>
    <code>{texte(d.cible)}</code>
    {!!(d.support || d.volume) && (
      <small>
        Sur {texte(d.support) || "un support inconnu"}
        {!!d.volume && ` nommé « ${texte(d.volume)} »`}
      </small>
    )}
    {!!d.arguments && <small>Arguments : {texte(d.arguments)}</small>}
    <Provenance donnees={d} />
  </>
);

const TraceOuverture = ({ donnees: d }: { donnees: Donnees }) => (
  <>
    {texte(d.source)}
    {!!d.programme && <small>{texte(d.programme)}</small>}
    {!!d.utilisateur && <small>Compte {texte(d.utilisateur)}</small>}
    {Number(d.ouvertures) > 1 && <small>{Number(d.ouvertures).toLocaleString("fr")} fois</small>}
  </>
);

export const Corbeille = ({ donnees: d }: { donnees: Donnees }) => (
  <>
    <code>{texte(d.chemin_origine)}</code>
    <small>{taille(d.octets)}</small>
    <Provenance donnees={d} />
  </>
);

export const EnLigne = ({ donnees: d }: { donnees: Donnees }) => (
  <>
    {texte(d.service)}, {texte(d.action)}
    {!!d.nom && <code>{texte(d.nom)}</code>}
    {!!d.compte && <small>Compte {texte(d.compte)}</small>}
    {!!d.md5 && <small>MD5 {texte(d.md5)}</small>}
    <Provenance donnees={d} />
  </>
);

export const Installe = ({ donnees: d }: { donnees: Donnees }) => (
  <>
    <span className="lignes">
      {texte(d.nom)} {texte(d.version)}
    </span>
    {!!d.editeur && <small>{texte(d.editeur)}</small>}
    {!!d.dossier && <small>{texte(d.dossier)}</small>}
  </>
);

const Extrait = ({ donnees: d }: { donnees: Donnees }) => (
  <>
    <code>{texte(d.chemin)}</code>
    <small>{taille(d.octets)}</small>
    {d.efface === true && <small className="signal">Effacé</small>}
    {!!d.cliche_du && <small className="signal">Copie gardée par Windows le {instant(d.cliche_du)}</small>}
  </>
);

const dates: Record<string, string> = {
  envoi: "Envoyé", reception: "Reçu", creation: "Créé", modification: "Enregistré", impression: "Imprimé",
};
const Date_ = ({ constat: c }: { constat: Constat }) => (
  <>
    {instant(c.date) || "Inconnue"}
    {c.type_date && dates[c.type_date] && <small>{dates[c.type_date]}</small>}
    {c.donnees.heure_locale === true && <small>Heure de l'appareil, pas en UTC</small>}
  </>
);

type Colonnes = [string, (c: Constat) => ReactNode][];
export type TypeDocument = Extract<
  TypeConstat,
  | "courriel" | "document" | "message" | "appel" | "contact" | "fichier_ouvert" | "corbeille"
  | "fichier_en_ligne" | "fichier_indexe" | "document_extrait" | "programme_installe"
>;

/** Les colonnes de ce que lit le moteur des courriels et documents, et le registre de Windows. */
export const colonnesDocuments: Record<TypeDocument, Colonnes> = {
  courriel: [
    ["Date", (c) => <Date_ constat={c} />],
    ["Courriel", (c) => <Courriel donnees={c.donnees} />],
    ["Correspondants", (c) => <Correspondants donnees={c.donnees} />],
    [
      "Boîte",
      (c) => (
        <>
          <small>{texte(c.donnees.dossier)}</small>
          <small>{texte(c.donnees.boite)}</small>
        </>
      ),
    ],
  ],
  document: [
    ["Date du document", (c) => <Date_ constat={c} />],
    ["Document", (c) => <Document donnees={c.donnees} />],
    [
      "Contenu",
      (c) => (
        <>
          {texte(c.donnees.contenu)}
          <small>{taille(c.donnees.octets)}</small>
          {!!c.donnees.position && <small>Pris à {texte(c.donnees.position)}</small>}
        </>
      ),
    ],
    [
      "Auteur",
      (c) => (
        <>
          {texte(c.donnees.auteur) || "Inconnu"}
          {!!c.donnees.modifie_par && c.donnees.modifie_par !== c.donnees.auteur && (
            <small>Modifié par {texte(c.donnees.modifie_par)}</small>
          )}
          {!!c.donnees.logiciel && <small>{texte(c.donnees.logiciel)}</small>}
        </>
      ),
    ],
  ],
  message: [
    ["Date", (c) => <Date_ constat={c} />],
    ["Message", (c) => <Message donnees={c.donnees} />],
    ["Correspondant", (c) => <Correspondant donnees={c.donnees} />],
  ],
  appel: [
    ["Date", (c) => instant(c.date) || "Inconnue"],
    ["Correspondant", (c) => <Correspondant donnees={c.donnees} />],
    ["Origine", (c) => <Provenance donnees={c.donnees} />],
  ],
  contact: [
    ["Contact", (c) => <Contact donnees={c.donnees} />],
    ["Coordonnées", (c) => <span className="lignes">{texte(c.donnees.coordonnees)}</span>],
    ["Carnet", (c) => texte(c.donnees.application)],
  ],
  fichier_ouvert: [
    ["Ouvert", (c) => instant(c.date) || "Date inconnue"],
    ["Fichier ou dossier", (c) => <FichierOuvert donnees={c.donnees} />],
    ["Trace", (c) => <TraceOuverture donnees={c.donnees} />],
  ],
  corbeille: [
    ["Jeté", (c) => instant(c.date) || "Date inconnue"],
    ["Fichier", (c) => <Corbeille donnees={c.donnees} />],
    ["Compte (SID)", (c) => <small>{texte(c.donnees.sid)}</small>],
  ],
  fichier_en_ligne: [
    ["Date", (c) => instant(c.date) || "Inconnue"],
    ["Trace", (c) => <EnLigne donnees={c.donnees} />],
    ["Taille", (c) => taille(c.donnees.octets)],
  ],
  fichier_indexe: [
    ["Modifié", (c) => instant(c.date) || "Inconnu"],
    [
      "Fichier",
      (c) => (
        <>
          <code>{texte(c.donnees.chemin)}</code>
          <small>{texte(c.donnees.genre)}</small>
          {!!c.donnees.texte && <small>{court(c.donnees.texte)}</small>}
        </>
      ),
    ],
    ["Vu par Windows", (c) => instant(c.donnees.vu_le) || "Inconnu"],
  ],
  document_extrait: [
    ["Fichier", (c) => <Extrait donnees={c.donnees} />],
    ["Empreinte SHA-256", (c) => <code>{texte(c.donnees.sha256)}</code>],
  ],
  programme_installe: [
    ["Installé", (c) => instant(c.date) || "Date inconnue"],
    ["Programme", (c) => <Installe donnees={c.donnees} />],
    ["Compte", (c) => texte(c.donnees.utilisateur) || "Tous"],
  ],
};

/** Ce qu'il faut savoir avant de lire un tableau de cette sorte. */
export const aidesDocuments: Partial<Record<TypeConstat, string>> = {
  courriel:
    " Un expéditeur peut mentir sur son nom, son adresse et sa date. Un courriel effacé peut n'être retrouvé qu'en partie.",
  document:
    " Le contenu est reconnu à ses octets, pas à son nom. L'auteur et les dates sont ceux que le document porte : ils se modifient.",
  message: " Messages gardés par le téléphone ou l'application. Un message effacé peut manquer.",
  fichier_ouvert:
    " Raccourcis, dossiers et listes que Windows garde quand une personne ouvre un fichier. La trace reste quand le fichier a disparu.",
  corbeille: " Ce que Windows a noté au moment où le fichier a été jeté.",
  fichier_en_ligne: " Ce que le logiciel de stockage a noté sur l'ordinateur. Le compte en ligne peut contenir autre chose.",
  fichier_indexe: " La liste que Windows tient pour ses recherches. Elle garde parfois le début d'un fichier disparu.",
  programme_installe: " Programmes inscrits au registre. Un programme portable n'y est pas.",
  document_extrait: "Fichiers sortis de l'image, sans la modifier, pour être lus par le moteur des courriels et documents.",
};

/** Une ligne de la chronologie. */
export function decrireDocument(type: TypeDocument, type_date: string | null, d: Donnees): ReactNode {
  switch (type) {
    case "courriel":
      return (
        <>
          Courriel {type_date === "reception" ? "reçu" : "envoyé"} : <Courriel donnees={d} />
          <Correspondants donnees={d} />
        </>
      );
    case "document":
      return (
        <>
          Document {type_date === "creation" ? "créé" : type_date === "impression" ? "imprimé" : "enregistré"}, d'après
          ses propres données
          <Document donnees={d} />
        </>
      );
    case "message":
      return (
        <>
          Message {texte(d.sens)} : <Message donnees={d} />
          <Correspondant donnees={d} />
        </>
      );
    case "appel":
      return (
        <>
          Appel <Correspondant donnees={d} />
          <Provenance donnees={d} />
        </>
      );
    case "contact":
      return (
        <>
          Contact <Contact donnees={d} />
        </>
      );
    case "fichier_ouvert":
      return (
        <>
          {type_date === "ouverture" ? "Ouvert" : "Trace d'ouverture"}
          {!!d.utilisateur && ` par ${texte(d.utilisateur)}`} <FichierOuvert donnees={d} />
        </>
      );
    case "corbeille":
      return (
        <>
          Mis à la corbeille <Corbeille donnees={d} />
        </>
      );
    case "fichier_en_ligne":
      return <EnLigne donnees={d} />;
    case "fichier_indexe":
      return (
        <>
          Fichier modifié, d'après l'index de recherche <code>{texte(d.chemin)}</code>
        </>
      );
    case "document_extrait":
      return (
        <>
          Fichier sorti pour lecture <Extrait donnees={d} />
        </>
      );
    case "programme_installe":
      return (
        <>
          Programme installé : <Installe donnees={d} />
        </>
      );
  }
}
