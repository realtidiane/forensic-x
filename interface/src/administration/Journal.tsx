import { useCallback, useEffect, useState } from "react";
import { Erreur } from "../composants";
import { formaterDate, nommerAction } from "../format";
import { appeler } from "../service";
import type { EntreeCompte } from "./types";

const PAR_PAGE = 100;
const champs: Record<string, string> = { nom: "Nom", prenom: "Prénom", courriel: "Courriel", roles: "Rôles" };

/** « chef (sujet) ; rôles : … » : l'identifiant suffit à l'écran. */
export const nommerActeur = (acteur: string) => acteur.split(" (")[0];

export function Entrees({ entrees, courte }: { entrees: EntreeCompte[]; courte?: boolean }) {
  return (
    <ol className={courte ? "chaine courte" : "chaine"}>
      {entrees.map((e) => (
        <li key={e.sequence} className={e.action === "administration_echouee" ? "incident" : undefined}>
          {!courte && <time dateTime={e.date_utc}>{formaterDate(e.date_utc)}</time>}
          <div>
            <strong>{nommerAction(e.action)}</strong> : {e.details.identifiant}
            <br />
            {e.motif}
            {!courte && e.action === "administration_echouee" && e.details.action && (
              <small className="lignes">Action demandée : {nommerAction(e.details.action)}</small>
            )}
            {!courte &&
              Object.entries(champs).map(
                ([champ, libelle]) =>
                  e.details[champ] && (
                    <small key={champ} className="lignes">
                      {libelle} : {e.details[champ]}
                      {`${champ}_avant` in e.details && `, avant : ${e.details[`${champ}_avant`] ?? "aucun"}`}
                    </small>
                  ),
              )}
            <small className="lignes">par {nommerActeur(e.acteur)}{courte && `, ${formaterDate(e.date_utc)}`}</small>
          </div>
          {!courte && <code title="Numéro dans le journal du registre">n° {e.sequence}</code>}
        </li>
      ))}
    </ol>
  );
}

/** Tout ce qui a été fait aux comptes. Rien ne s'y efface, pas même pour un administrateur. */
export function JournalDesComptes({ identifiant, version }: { identifiant?: string; version?: number }) {
  const [entrees, setEntrees] = useState<EntreeCompte[]>();
  const [fini, setFini] = useState(false);
  const [erreur, setErreur] = useState<string>();
  const lire = useCallback(
    async (avant?: number) => {
      const filtres = new URLSearchParams();
      if (identifiant) filtres.set("identifiant", identifiant);
      if (avant) filtres.set("avant", String(avant));
      try {
        const lues = await appeler<EntreeCompte[]>("GET", `/journal-des-comptes?${filtres}`);
        setEntrees((deja) => (avant ? [...(deja ?? []), ...lues] : lues));
        setFini(lues.length < PAR_PAGE);
        setErreur(undefined);
      } catch (e) {
        setErreur((e as Error).message);
      }
    },
    [identifiant],
  );
  useEffect(() => void lire(), [lire, version]);
  return (
    <>
      <Erreur message={erreur} />
      {entrees?.length === 0 && <p className="aide">Aucune action enregistrée.</p>}
      {entrees && <Entrees entrees={entrees} courte={!!identifiant} />}
      {entrees && !fini && (
        <button className="discret" onClick={() => void lire(entrees.at(-1)?.sequence)}>
          Voir les actions plus anciennes
        </button>
      )}
    </>
  );
}

export function PageJournal() {
  return (
    <>
      <h1>Journal des comptes</h1>
      <p className="lecture">
        Chaque action sur un compte est inscrite ici avant d'être faite, avec son motif. Ces entrées
        suivent la même chaîne et les mêmes scellés que celles des preuves.
      </p>
      <JournalDesComptes />
    </>
  );
}
