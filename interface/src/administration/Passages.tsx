import { Check, CircleAlert } from "lucide-react";
import type { ReactNode } from "react";
import { Depuis, Pastille } from "../composants";
import { formaterDate } from "../format";
import type { Appareil, Connexion, Session } from "./types";

/** Trois listes d'un compte, lues par l'administrateur sur sa fiche et par la personne sur la sienne. */
function Passages<T>(props: { lignes: T[]; vide: string; cle: (x: T) => string; children: (x: T) => ReactNode }) {
  if (props.lignes.length === 0) return <p className="aide">{props.vide}</p>;
  return (
    <ul className="passages">
      {props.lignes.map((x) => <li key={props.cle(x)}>{props.children(x)}</li>)}
    </ul>
  );
}

export const ListeSessions = ({ sessions, vide }: { sessions: Session[]; vide: string }) => (
  <Passages lignes={sessions} vide={vide} cle={(s) => s.id}>
    {(s) => (
      <>
        Depuis {s.adresse}
        <small className="lignes">ouverte {formaterDate(s.debut)}, active il y a <Depuis instant={s.derniere_activite} /></small>
      </>
    )}
  </Passages>
);

export const ListeAppareils = ({ appareils }: { appareils: Appareil[] }) => (
  <Passages lignes={appareils} vide="Aucun : le code est demandé à chaque connexion." cle={(a) => a.id}>
    {(a) => (
      <>
        {a.nom}
        <small className="lignes">ajouté {formaterDate(a.ajoute_le)}, sans code jusqu'au {formaterDate(a.expire_le)}</small>
      </>
    )}
  </Passages>
);

export const ListeConnexions = ({ connexions }: { connexions: Connexion[] }) => (
  <Passages lignes={connexions.slice(0, 8)} vide="Aucune connexion enregistrée." cle={(x) => x.date_utc}>
    {(x) => (
      <>
        <Pastille ton={x.reussie ? "succes" : "incident"} icone={x.reussie ? Check : CircleAlert}>
          {x.reussie ? "Réussie" : "Refusée"}
        </Pastille>
        <small>{formaterDate(x.date_utc)}, depuis {x.adresse}</small>
      </>
    )}
  </Passages>
);
