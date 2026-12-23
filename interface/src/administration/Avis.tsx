import { useEffect, useState } from "react";
import { appeler } from "../service";
import { nommerAction, formaterDate } from "../format";
import { nommerActeur } from "./Journal";
import type { EntreeCompte } from "./types";
import "./administration.css";

/** Ce qu'un administrateur a fait à ce compte depuis la dernière lecture. Une réinitialisation que
 * la personne n'a pas demandée doit lui sauter aux yeux. */
export function Avis({ sujet, identifiant }: { sujet: string; identifiant: string }) {
  const cle = `forensicx-avis-${sujet}`;
  const [avis, setAvis] = useState<EntreeCompte[]>([]);
  useEffect(() => {
    // Secondaire : un échec ici ne doit pas gêner le travail.
    appeler<EntreeCompte[]>("GET", "/moi/avis")
      .then((lus) => setAvis(lus.filter((a) => a.sequence > Number(localStorage.getItem(cle) ?? 0))))
      .catch(() => {});
  }, [cle]);
  if (avis.length === 0) return null;
  return (
    <section className="avis-compte" aria-label="Avis sur les comptes">
      <div>
        <strong>Un administrateur a agi sur des comptes</strong>
        <ul>
          {avis.map((a) => (
            <li key={a.sequence}>
              {a.details.identifiant === identifiant
                ? `Votre compte : ${nommerAction(a.action).toLowerCase()}`
                : `${a.details.identifiant} peut maintenant lire toutes les affaires (rôle auditeur)`}
              , par {nommerActeur(a.acteur)}, {formaterDate(a.date_utc)}. Motif : {a.motif}
            </li>
          ))}
        </ul>
        <small>Si vous ne vous y attendiez pas, prévenez un responsable ou un auditeur.</small>
      </div>
      <button
        className="discret"
        onClick={() => {
          localStorage.setItem(cle, String(Math.max(...avis.map((a) => a.sequence))));
          setAvis([]);
        }}
      >
        J'ai lu
      </button>
    </section>
  );
}
