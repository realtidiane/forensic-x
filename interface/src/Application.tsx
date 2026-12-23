import { FolderPlus, LayoutDashboard, LogOut, Menu, Moon, ScrollText, Search, ShieldCheck, Sun } from "lucide-react";
import { type FormEvent, useCallback, useEffect, useState } from "react";
import { Accueil } from "./Accueil";
import { Avis } from "./administration/Avis";
import { PageJournal } from "./administration/Journal";
import { useActivite } from "./activite";
import { DossierAffaire, onglets } from "./DossierAffaire";
import { Annonces, Champ, Erreur, Icone, valeurs } from "./composants";
import { type Destination, Palette } from "./Palette";
import {
  type Anomalie,
  appeler,
  keycloak,
  type Moi,
  type ResumeAffaire,
} from "./service";
import { useTheme } from "./theme";

const lireAncre = () => window.location.hash.slice(1);

export function Application({ moi }: { moi: Moi }) {
  const [affaires, setAffaires] = useState<ResumeAffaire[]>();
  const [erreur, setErreur] = useState<string>();
  const [ancre, setAncre] = useState(lireAncre);
  const [recherche, setRecherche] = useState(false);
  const [deplie, setDeplie] = useState(false);
  const suivi = useActivite();
  // « affaire/onglet/analyse », ou le nom d'une page.
  const [page = "", onglet, analyse] = ancre.split("/");
  const dossier = /^[0-9a-f-]{36}$/.test(page);

  const chargerSuivi = suivi.charger;
  const charger = useCallback(async () => {
    try {
      setAffaires(await appeler<ResumeAffaire[]>("GET", "/affaires"));
      setErreur(undefined);
    } catch (e) {
      setErreur((e as Error).message);
    }
  }, []);
  const actualiser = useCallback(async () => {
    await Promise.all([charger(), chargerSuivi()]);
  }, [charger, chargerSuivi]);

  useEffect(() => {
    void charger();
    const suivre = () => {
      setAncre(lireAncre());
      setDeplie(false);
    };
    const raccourci = (e: KeyboardEvent) => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k" && !document.querySelector("dialog[open]")) {
        e.preventDefault();
        setRecherche(true);
      }
    };
    window.addEventListener("hashchange", suivre);
    window.addEventListener("keydown", raccourci);
    return () => {
      window.removeEventListener("hashchange", suivre);
      window.removeEventListener("keydown", raccourci);
    };
  }, [charger]);
  // Les navigateurs récents rendent une promesse : elle ne doit pas sortir de l'effet.
  useEffect(() => void window.scrollTo(0, 0), [page, analyse]);

  const responsable = moi.roles.includes("responsable");
  const controleur = moi.roles.includes("auditeur") || moi.roles.includes("gardien");
  const pages: Destination[] = [
    { nom: "Tableau de bord", vers: "#", icone: LayoutDashboard },
    ...(controleur ? [{ nom: "Contrôler le registre", vers: "#controle", icone: ShieldCheck }] : []),
    ...(moi.roles.includes("auditeur")
      ? [{ nom: "Journal des comptes", vers: "#journal-des-comptes", icone: ScrollText }]
      : []),
  ];
  const courante = affaires?.find((a) => a.id === page);
  const activites = new Map(suivi.activite?.affaires.map((a) => [a.affaire_id, a]));

  return (
    <div className="cadre">
      {recherche && (
        <Palette
          pages={[
            ...(courante
              ? onglets.map((o) => ({
                  nom: o.nom, detail: courante.reference, vers: `#${courante.id}/${o.code}`, icone: o.icone,
                }))
              : []),
            ...pages,
            ...(responsable ? [{ nom: "Ouvrir une affaire", vers: "#nouvelle", icone: FolderPlus }] : []),
          ]}
          affaires={affaires ?? []}
          fermer={() => setRecherche(false)}
        />
      )}
      <header className={deplie ? "rail deplie" : "rail"}>
        <div className="tete">
          <a href="#" className="marque">
            <img src="/icone.svg" alt="" width="26" height="26" />
            FORENSIC-X
          </a>
          <button className="nu ouvrir-menu" aria-expanded={deplie} onClick={() => setDeplie(!deplie)}>
            <Icone de={Menu} />
            Menu
          </button>
        </div>
        <button className="chercher" onClick={() => setRecherche(true)}>
          <Icone de={Search} />
          Aller à…
          <kbd>Ctrl K</kbd>
        </button>
        <nav className="menu" aria-label="Pages">
          {pages.map((p) => (
            <a key={p.vers} href={p.vers} aria-current={`#${page}` === p.vers ? "page" : undefined}>
              <Icone de={p.icone} />
              {p.nom}
            </a>
          ))}
        </nav>
        <nav className="affaires" aria-label="Affaires">
          <div>
            <h2>Affaires</h2>
            {affaires && <small>{affaires.length}</small>}
          </div>
          {responsable && (
            <a className="action ouvrir" href="#nouvelle">
              <Icone de={FolderPlus} />
              Ouvrir une affaire
            </a>
          )}
          <Erreur message={erreur} />
          {affaires?.length === 0 && (
            <p className="aide">
              {responsable ? "Aucune affaire ouverte." : "Aucune affaire ne vous est confiée."}
            </p>
          )}
          <ul className="liste-affaires">
            {affaires?.map((a) => {
              const s = activites.get(a.id);
              return (
                <li key={a.id}>
                  <a href={`#${a.id}`} aria-current={page === a.id ? "page" : undefined}>
                    <span>
                      <strong>{a.reference}</strong>
                      <span>{a.intitule}</span>
                      <small>
                        {a.preuves} {a.preuves > 1 ? "preuves" : "preuve"}
                        {a.statut === "cloturee" && ", clôturée"}
                      </small>
                    </span>
                    <span className="marques">
                      {!!s?.en_cours && (
                        <span className="point" role="img" aria-label="analyse en cours" title="Analyse en cours" />
                      )}
                      {!!s?.echouees && (
                        <span
                          className="compteur"
                          role="img"
                          aria-label={`${s.echouees} en échec`}
                          title="Analyses en échec, à reprendre"
                        >
                          {s.echouees}
                        </span>
                      )}
                    </span>
                  </a>
                </li>
              );
            })}
          </ul>
        </nav>
        <PiedDeRail moi={moi} />
      </header>

      <main>
        <Avis sujet={moi.sujet} identifiant={moi.identifiant} />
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
        ) : page === "journal-des-comptes" && moi.roles.includes("auditeur") ? (
          <PageJournal />
        ) : dossier ? (
          <DossierAffaire
            key={page}
            id={page}
            moi={moi}
            apres={actualiser}
            onglet={onglet}
            analyse={analyse}
            suivie={activites.get(page)}
          />
        ) : page ? (
          <p className="vide">
            Cette page n'existe pas. <a href="#">Revenir au tableau de bord</a>
          </p>
        ) : (
          <Accueil
            affaires={affaires}
            activite={suivi.activite}
            erreur={erreur ?? suivi.erreur}
            responsable={responsable}
          />
        )}
      </main>
      <Annonces />
    </div>
  );
}

/** Qui est connecté, le thème et la déconnexion, au bas du menu. */
export function PiedDeRail({ moi }: { moi: Moi }) {
  const [theme, changerTheme] = useTheme();
  return (
    <div className="compte">
      <div>
        <span className="initiales" aria-hidden="true">
          {moi.nom.split(/\s+/).map((m) => m[0]).join("").slice(0, 2).toUpperCase()}
        </span>
        <span>
          {moi.nom}
          <small>{moi.roles.join(", ")}</small>
        </span>
        <button
          className="nu theme"
          aria-label={theme === "nuit" ? "Passer en clair" : "Passer en sombre"}
          title={theme === "nuit" ? "Passer en clair" : "Passer en sombre"}
          onClick={changerTheme}
        >
          <Icone de={theme === "nuit" ? Sun : Moon} />
        </button>
      </div>
      <button className="discret" onClick={() => keycloak.logout()}>
        <Icone de={LogOut} />
        Se déconnecter
      </button>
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
