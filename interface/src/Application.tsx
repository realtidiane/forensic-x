import {
  FolderOpen, FolderPlus, HardDrive, LayoutDashboard, type LucideIcon, ScanSearch, ScrollText, ShieldCheck,
} from "lucide-react";
import { type FormEvent, type ReactNode, useCallback, useEffect, useState } from "react";
import { Accueil } from "./Accueil";
import { Avis } from "./administration/Avis";
import { PageJournal } from "./administration/Journal";
import { useActivite } from "./activite";
import { Cadre, type Etape } from "./Cadre";
import { DossierAffaire, onglets } from "./DossierAffaire";
import { Champ, Erreur, Icone, Titre, valeurs } from "./composants";
import { PageAffaires, PageAnalyses, PagePreuves } from "./Listes";
import { Palette } from "./Palette";
import {
  type ActiviteDuRegistre, type Anomalie, appeler, type Moi, type ResumeAffaire,
} from "./service";

const lireAncre = () => window.location.hash.slice(1);
/** Affaires montrées dans le menu quand aucune n'est ouverte. */
const RECENTES = 6;

interface Page {
  nom: string;
  ancre: string;
  icone: LucideIcon;
  marque?: ReactNode;
}

export function Application({ moi }: { moi: Moi }) {
  const [affaires, setAffaires] = useState<ResumeAffaire[]>();
  const [registre, setRegistre] = useState<ActiviteDuRegistre>();
  const [erreur, setErreur] = useState<string>();
  const [ancre, setAncre] = useState(lireAncre);
  const [recherche, setRecherche] = useState(false);
  const [placeMenu, setPlaceMenu] = useState<HTMLElement | null>(null);
  const suivi = useActivite();
  // « affaire/écran/détail », ou le nom d'une page.
  const [page = "", onglet, analyse] = ancre.split("/");
  const dossier = /^[0-9a-f-]{36}$/.test(page);

  const chargerSuivi = suivi.charger;
  const charger = useCallback(async () => {
    try {
      const [lues, activite] = await Promise.all([
        appeler<ResumeAffaire[]>("GET", "/affaires"),
        appeler<ActiviteDuRegistre>("GET", "/activite"),
      ]);
      setAffaires(lues);
      setRegistre(activite);
      setErreur(undefined);
    } catch (e) {
      setErreur((e as Error).message);
    }
  }, []);
  const actualiser = useCallback(async () => {
    await Promise.all([charger(), chargerSuivi()]);
  }, [charger, chargerSuivi]);

  // Une analyse finie, une preuve déposée par quelqu'un d'autre : les listes suivent sans recharger.
  const finies = suivi.activite?.recentes.filter((a) => a.finie_le).length;
  useEffect(() => void charger(), [charger, finies]);
  useEffect(() => {
    const suivre = () => setAncre(lireAncre());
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
  }, []);
  // Choisir une autre preuve dans la liste ne remonte pas la page.
  const ecran = onglet === "preuves" ? `${page}/preuves` : ancre;
  // Les navigateurs récents rendent une promesse : elle ne doit pas sortir de l'effet.
  useEffect(() => void window.scrollTo(0, 0), [ecran]);

  const responsable = moi.roles.includes("responsable");
  const auditeur = moi.roles.includes("auditeur");
  const controleur = auditeur || moi.roles.includes("gardien");
  const actives = suivi.activite?.affaires.reduce((n, a) => n + a.en_cours, 0) ?? 0;
  const nombrePreuves = affaires?.reduce((n, a) => n + a.preuves, 0) ?? 0;
  const espace: Page[] = [
    { nom: "Tableau de bord", ancre: "", icone: LayoutDashboard },
    { nom: "Affaires", ancre: "affaires", icone: FolderOpen, marque: !!affaires?.length && <b>{affaires.length}</b> },
    { nom: "Preuves", ancre: "preuves", icone: HardDrive, marque: nombrePreuves > 0 && <b>{nombrePreuves}</b> },
    {
      nom: "Analyses", ancre: "analyses", icone: ScanSearch,
      marque: actives > 0 && <b className="vif">{actives} en cours</b>,
    },
  ];
  const controles: Page[] = [
    ...(controleur ? [{ nom: "Contrôler le registre", ancre: "controle", icone: ShieldCheck }] : []),
    ...(auditeur ? [{ nom: "Journal des comptes", ancre: "journal-des-comptes", icone: ScrollText }] : []),
  ];
  const courante = affaires?.find((a) => a.id === page);
  const activites = new Map(suivi.activite?.affaires.map((a) => [a.affaire_id, a]));
  const derniere = (a: ResumeAffaire) => activites.get(a.id)?.derniere ?? a.creee_le;
  const references = new Map(affaires?.map((a) => [a.id, a.reference]));
  const preuves = new Map(registre?.preuves.map((p) => [p.id, p.nom]));

  const lien = (p: Page) => (
    <a key={p.ancre} href={`#${p.ancre}`} aria-current={page === p.ancre ? "page" : undefined}>
      <Icone de={p.icone} />
      {p.nom}
      {p.marque}
    </a>
  );
  const nomDePage =
    page === "nouvelle" ? "Ouvrir une affaire" : [...espace, ...controles].find((p) => p.ancre === page)?.nom;
  const fil: Etape[] = dossier
    ? [
        { nom: "Affaires", vers: "#affaires" },
        ...(courante ? [{ nom: courante.reference, vers: `#${page}`, reference: true }] : []),
        { nom: onglets.find((o) => o.code === onglet)?.nom ?? "Synthèse" },
      ]
    : [
        ...(page === "nouvelle" ? [{ nom: "Affaires", vers: "#affaires" }] : []),
        { nom: nomDePage ?? "Page inconnue" },
      ];

  const contenu = () => {
    if (dossier)
      return (
        <DossierAffaire
          key={page}
          id={page}
          moi={moi}
          apres={actualiser}
          onglet={onglet}
          analyse={analyse}
          suivie={activites.get(page)}
          menu={placeMenu}
        />
      );
    if (page === "nouvelle" && responsable) return <NouvelleAffaire apres={charger} />;
    if (page === "controle" && controleur) return <Controle />;
    if (page === "journal-des-comptes" && auditeur) return <PageJournal />;
    const communs = { activite: suivi.activite, references, preuves };
    if (page === "affaires")
      return (
        <PageAffaires affaires={affaires} activite={suivi.activite} erreur={erreur} responsable={responsable} />
      );
    if (page === "preuves")
      return <PagePreuves registre={registre} references={references} total={nombrePreuves} erreur={erreur} />;
    if (page === "analyses") return <PageAnalyses {...communs} erreur={suivi.erreur} />;
    if (page)
      return (
        <p className="vide">
          Cette page n'existe pas. <a href="#">Revenir au tableau de bord</a>
        </p>
      );
    return (
      <Accueil
        {...communs}
        affaires={affaires}
        registre={registre}
        erreur={erreur ?? suivi.erreur}
        responsable={responsable}
      />
    );
  };

  return (
    <Cadre
      moi={moi}
      fil={fil}
      chercher={() => setRecherche(true)}
      menu={
        <>
          <nav aria-label="Espace de travail">
            <h2>Espace de travail</h2>
            {espace.map(lien)}
          </nav>
          {controles.length > 0 && (
            <nav aria-label="Contrôle">
              <h2>Contrôle</h2>
              {controles.map(lien)}
            </nav>
          )}
          {/* L'affaire ouverte y range ses propres rubriques. */}
          <div ref={setPlaceMenu} />
          {!dossier && affaires && (
            <nav aria-label="Affaires récentes">
              <h2>Affaires récentes</h2>
              {affaires.length === 0 && (
                <p className="aide">{responsable ? "Aucune affaire ouverte." : "Aucune affaire ne vous est confiée."}</p>
              )}
              {[...affaires]
                .sort((a, b) => derniere(b).localeCompare(derniere(a)))
                .slice(0, RECENTES)
                .map((a) => (
                  <a key={a.id} href={`#${a.id}`} title={a.intitule}>
                    <span>
                      <span className="mono preuve">{a.reference}</span> {a.intitule}
                    </span>
                  </a>
                ))}
            </nav>
          )}
        </>
      }
    >
      {recherche && (
        <Palette
          pages={[
            ...(courante
              ? onglets.map((o) => ({
                  nom: o.nom, detail: courante.reference, vers: `#${courante.id}/${o.code}`, icone: o.icone,
                }))
              : []),
            ...[...espace, ...controles].map((p) => ({ nom: p.nom, vers: `#${p.ancre}`, icone: p.icone })),
            ...(responsable ? [{ nom: "Ouvrir une affaire", vers: "#nouvelle", icone: FolderPlus }] : []),
            ...(affaires ?? []).map((a) => ({
              nom: a.reference, detail: a.intitule, vers: `#${a.id}`, icone: FolderOpen,
            })),
            ...(registre?.preuves ?? []).map((p) => ({
              nom: p.nom, detail: references.get(p.affaire_id), vers: `#${p.affaire_id}/preuves/${p.id}`,
              icone: HardDrive, indice: p.sha256,
            })),
          ]}
          fermer={() => setRecherche(false)}
        />
      )}
      <Avis sujet={moi.sujet} identifiant={moi.identifiant} />
      {moi.alerte && (
        <p className="erreur" role="alert">
          Au démarrage, le registre ne correspondait pas aux scellés externes : base restaurée ou
          entrées supprimées. Suspendez les dépôts et prévenez la personne qui administre le
          serveur. Un gardien ou un auditeur peut lancer « Contrôler le registre ».
        </p>
      )}
      {dossier ? (
        contenu()
      ) : (
        <div className="vue" key={page}>
          {contenu()}
        </div>
      )}
    </Cadre>
  );
}

/** L'affaire est ouverte même si le scellé échoue : on reste sur la page pour le dire. */
function NouvelleAffaire({ apres }: { apres: () => Promise<void> }) {
  const [erreur, setErreur] = useState<string>();
  const [essai, setEssai] = useState(false);
  async function ouvrir(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    const saisie = valeurs(e.currentTarget);
    try {
      const { id, avertissement } = await appeler<{ id: string; avertissement: string | null }>(
        "POST",
        "/affaires",
        { ...saisie, essai, ia: essai && saisie.ia === "oui" },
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
      <Titre nom="Ouvrir une affaire" />
      <Champ nom="reference" libelle="Référence" aide="Unique, par exemple 2026-014." />
      <Champ nom="intitule" libelle="Intitulé" />
      <div className="champ">
        <label>
          <input
            type="checkbox"
            checked={essai}
            aria-describedby="essai-aide"
            onChange={(e) => setEssai(e.target.checked)}
          />{" "}
          C'est un essai
        </label>
        <small id="essai-aide">
          Pour des données publiques ou fictives, jamais une vraie preuve. La référence commence alors par
          « ESSAI- », et ce choix ne se change plus.
        </small>
      </div>
      {essai && (
        <div className="champ">
          <label>
            <input type="checkbox" name="ia" value="oui" aria-describedby="ia-aide" /> Utiliser une IA
          </label>
          <small id="ia-aide">
            Pour résumer des constats choisis, si une IA est installée. Sans elle, tout le reste marche
            pareil. Vous pourrez changer d'avis dans l'écran Rapport.
          </small>
        </div>
      )}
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
      <Titre nom="Contrôler le registre">
        Le contrôle compare le journal, les fiches, le coffre et les scellés externes. Le contrôle
        complet relit aussi chaque original, ce qui peut durer plusieurs minutes.
      </Titre>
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
