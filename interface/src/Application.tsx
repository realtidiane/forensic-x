import { type FormEvent, useCallback, useEffect, useState } from "react";
import { DossierAffaire } from "./DossierAffaire";
import { Champ, Erreur, valeurs } from "./composants";
import {
  type Anomalie,
  appeler,
  keycloak,
  type Moi,
  type ResumeAffaire,
} from "./service";

const lireAncre = () => window.location.hash.slice(1);

export function Application({ moi }: { moi: Moi }) {
  const [affaires, setAffaires] = useState<ResumeAffaire[]>();
  const [erreur, setErreur] = useState<string>();
  const [page, setPage] = useState(lireAncre);

  const charger = useCallback(async () => {
    try {
      setAffaires(await appeler<ResumeAffaire[]>("GET", "/affaires"));
      setErreur(undefined);
    } catch (e) {
      setErreur((e as Error).message);
    }
  }, []);

  useEffect(() => {
    void charger();
    const suivre = () => setPage(lireAncre());
    window.addEventListener("hashchange", suivre);
    return () => window.removeEventListener("hashchange", suivre);
  }, [charger]);

  const responsable = moi.roles.includes("responsable");
  const controleur = moi.roles.includes("auditeur") || moi.roles.includes("gardien");

  return (
    <div className="cadre">
      <header className="barre">
        <a href="#" className="marque">
          <img src="/icone.svg" alt="" width="26" height="26" />
          FORENSIC-X
        </a>
        <span className="compte">
          {moi.nom} <small>{moi.roles.join(", ")}</small>
        </span>
        <button className="discret" onClick={() => keycloak.logout()}>
          Se déconnecter
        </button>
      </header>

      <nav className="affaires" aria-label="Affaires">
        <h2>Affaires</h2>
        <Erreur message={erreur} />
        {affaires?.length === 0 && (
          <p className="aide">
            {responsable
              ? "Aucune affaire. Ouvrez la première pour pouvoir déposer une preuve."
              : "Aucune affaire. Un responsable doit vous donner accès à la sienne."}
          </p>
        )}
        <ul>
          {affaires?.map((a) => (
            <li key={a.id}>
              <a href={`#${a.id}`} aria-current={page === a.id ? "page" : undefined}>
                <strong>{a.reference}</strong>
                <span>{a.intitule}</span>
                <small>
                  {a.preuves} {a.preuves > 1 ? "preuves" : "preuve"}
                  {a.statut === "cloturee" && ", clôturée"}
                </small>
              </a>
            </li>
          ))}
        </ul>
        {responsable && (
          <a className="action" href="#nouvelle">
            Ouvrir une affaire
          </a>
        )}
        {controleur && (
          <a className="action" href="#controle">
            Contrôler le registre
          </a>
        )}
      </nav>

      <main>
        {moi.alerte && (
          <p className="erreur" role="alert">
            Au démarrage, le registre ne correspondait pas aux scellés externes : base restaurée ou
            entrées supprimées. Suspendez les dépôts et prévenez la personne qui administre le
            serveur. Un gardien ou un auditeur peut lancer « Contrôler le registre ».
          </p>
        )}
        {page === "nouvelle" && responsable ? (
          <NouvelleAffaire apres={charger} />
        ) : page === "controle" && controleur ? (
          <Controle />
        ) : /^[0-9a-f-]{36}$/.test(page) ? (
          <DossierAffaire key={page} id={page} moi={moi} apres={charger} />
        ) : (
          <p className="vide">Choisissez une affaire pour voir ses preuves et son journal.</p>
        )}
      </main>
    </div>
  );
}

/** L'affaire est ouverte même si le scellé échoue : on reste sur la page pour le dire. */
function NouvelleAffaire({ apres }: { apres: () => Promise<void> }) {
  const [erreur, setErreur] = useState<string>();
  async function ouvrir(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    try {
      const { id, avertissement } = await appeler<{ id: string; avertissement: string | null }>(
        "POST",
        "/affaires",
        valeurs(e.currentTarget),
      );
      await apres();
      if (avertissement) setErreur(avertissement);
      else window.location.hash = id;
    } catch (e) {
      setErreur((e as Error).message);
    }
  }
  return (
    <form className="formulaire" onSubmit={ouvrir}>
      <h1>Ouvrir une affaire</h1>
      <Champ nom="reference" libelle="Référence" aide="Unique, par exemple 2026-014." />
      <Champ nom="intitule" libelle="Intitulé" />
      <Erreur message={erreur} />
      <button>Ouvrir l'affaire</button>
    </form>
  );
}

function Controle() {
  const [resultat, setResultat] = useState<Anomalie[]>();
  const [enCours, setEnCours] = useState(false);
  const [erreur, setErreur] = useState<string>();

  async function lancer(complet: boolean) {
    setEnCours(true);
    setResultat(undefined);
    setErreur(undefined);
    try {
      setResultat(await appeler<Anomalie[]>("POST", `/controle?complet=${complet}`));
    } catch (e) {
      setErreur((e as Error).message);
    } finally {
      setEnCours(false);
    }
  }

  return (
    <section>
      <h1>Contrôler le registre</h1>
      <p className="lecture">
        Le contrôle compare le journal, les fiches, le coffre et les scellés externes. Le contrôle
        complet relit aussi chaque original, ce qui peut durer plusieurs minutes.
      </p>
      <div className="boutons">
        <button disabled={enCours} onClick={() => lancer(false)}>
          Contrôler
        </button>
        <button className="discret" disabled={enCours} onClick={() => lancer(true)}>
          Contrôler et relire les originaux
        </button>
      </div>
      <div aria-live="polite">
        {enCours && <p>Contrôle en cours…</p>}
        <Erreur message={erreur} />
        {resultat?.length === 0 && <p className="succes">Aucune anomalie.</p>}
        {resultat && resultat.length > 0 && (
          <ul className="anomalies">
            {resultat.map((a) => (
              <li key={a.code + a.message}>{a.message}</li>
            ))}
          </ul>
        )}
      </div>
    </section>
  );
}
