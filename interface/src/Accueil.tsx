import {
  Check, CircleAlert, Copy, FileText, FolderOpen, HardDrive, type LucideIcon, ScanSearch, Users, Waypoints,
} from "lucide-react";
import { useEffect, useState } from "react";
import { nommerOutil } from "./Analyses";
import {
  Attente, BarreGravites, compterGraves, Depuis, Erreur, EtatAnalyse, type Gravites, Icone, Panneau, Pastille, Titre,
  rang,
} from "./composants";
import { enMoments, useAlertesGraves } from "./Enquete";
import { formaterDate, nommerAction } from "./format";
import { Frise } from "./Frise";
import { nombre, OuvrirUneAffaire } from "./Listes";
import { FriseDesOperations, habitude } from "./Operations";
import { Vignette } from "./Sceau";
import {
  type Activite, type ActiviteDuRegistre, type Affaire, type Analyse, appeler, type Operations, type ResumeAffaire,
} from "./service";
import { compter, tachesDeLAffaire, useAvancement } from "./taches";

type Suivie = Activite["affaires"][number];
const AFFAIRES_VUES = 6;

/** Relit les opérations quand une analyse change d'état, et l'état des moteurs de temps en temps. */
function useOperations(version: string) {
  const [vue, setVue] = useState<Operations>();
  useEffect(() => {
    let actuel = true;
    const lire = () => {
      if (document.hidden) return;
      // Secondaire : le reste du tableau de bord se lit sans la frise.
      appeler<Operations>("GET", "/analyses/operations").then(
        (r) => actuel && setVue(r),
        () => undefined,
      );
    };
    lire();
    const minuterie = setInterval(lire, 30_000);
    return () => {
      actuel = false;
      clearInterval(minuterie);
    };
  }, [version]);
  return vue;
}

/** Le tableau de bord : ce qui tourne, ce qui demande une action, et où en est chaque affaire. */
export function Accueil(props: {
  affaires?: ResumeAffaire[];
  activite?: Activite;
  registre?: ActiviteDuRegistre;
  references: Map<string, string>;
  preuves: Map<string, string>;
  erreur?: string;
  responsable: boolean;
}) {
  const { affaires, activite, registre, references, preuves } = props;
  const operations = useOperations(activite?.recentes.map((a) => a.id + a.etat).join() ?? "");
  const ouvrir = props.responsable && <OuvrirUneAffaire />;
  if (!affaires) return props.erreur ? <Erreur message={props.erreur} /> : <Attente />;
  if (affaires.length === 0)
    return (
      <>
        <Titre nom="Tableau de bord" actions={ouvrir} />
        <p className="vide">
          {props.responsable
            ? "Aucune affaire pour l'instant. Ouvrez la première : vous pourrez ensuite y déposer des preuves et lancer des analyses."
            : "Aucune affaire pour l'instant. Un responsable doit vous donner accès à la sienne."}
        </p>
      </>
    );

  const total = (lire: (a: Activite["affaires"][number]) => number) =>
    activite?.affaires.reduce((somme, a) => somme + lire(a), 0) ?? 0;
  const ouvertes = affaires.filter((a) => a.statut === "ouverte");
  const cloturees = affaires.length - ouvertes.length;
  const encours = activite?.recentes.filter((a) => !a.finie_le) ?? [];
  const nombrePreuves = affaires.reduce((n, a) => n + a.preuves, 0);
  const gravites: Gravites = {};
  for (const a of activite?.affaires ?? [])
    for (const [code, n] of Object.entries(a.alertes)) gravites[code] = (gravites[code] ?? 0) + n;
  const critiques = gravites.critical ?? 0;

  const muets = operations?.moteurs.filter((m) => m.vie === "muet") ?? [];
  const recentes = [...ouvertes].sort((x, y) => dernier(activite, y).localeCompare(dernier(activite, x)));
  const suivies = new Map(activite?.affaires.map((a) => [a.affaire_id, a]));
  const natures = new Set(registre?.preuves.map((p) => p.nature));
  const jours = operations && Array.from({ length: operations.jours }, (_, i) => {
    const fin = Date.parse(operations.maintenant) - (operations.jours - 1 - i) * 86_400_000;
    return operations.operations.filter((o) => {
      const t = Date.parse(o.demandee_le);
      return t <= fin && t > fin - 86_400_000;
    }).length;
  });
  return (
    <>
      <Titre nom="Tableau de bord" actions={ouvrir} />
      <Erreur message={props.erreur} />
      {muets.map((m) => (
        <p className="erreur" role="alert" key={m.outil}>
          Le moteur {nommerOutil(m.outil)} ne répond plus. Ses analyses attendent : prévenez la personne qui administre le serveur.
        </p>
      ))}
      <div className="tete-bord">
        {recentes[0] ? (
          <Reprendre key={recentes[0].id} affaire={recentes[0]} suivie={suivies.get(recentes[0].id)} />
        ) : (
          <p className="vide">Toutes les affaires sont clôturées. Elles restent lisibles.</p>
        )}
        <div className="indices">
          <a href="#affaires">
            <span>Affaires ouvertes</span>
            <strong>{nombre(ouvertes.length)}</strong>
            <small>{cloturees ? `${nombre(cloturees)} ${cloturees > 1 ? "clôturées" : "clôturée"}` : "aucune clôturée"}</small>
          </a>
          <a href="#preuves">
            <span>Preuves au coffre</span>
            <strong>{nombre(nombrePreuves)}</strong>
            <span className="files">{[...natures].slice(0, 4).map((n) => <span key={n} title={n}><Vignette nature={n} /></span>)}</span>
          </a>
          <a href="#analyses">
            <span>{operations ? `Analyses en ${operations.jours} jours` : "Analyses"}</span>
            <strong>{operations ? nombre(operations.operations.length) : "…"}</strong>
            {jours && <Barres valeurs={jours} />}
          </a>
          <div>
            <span>Alertes graves</span>
            <strong className={critiques ? "incident" : undefined}>{nombre(compterGraves(gravites))}</strong>
            <small>
              {total((a) => a.cherchees)
                ? `dont ${nombre(critiques)} ${critiques > 1 ? "critiques" : "critique"}`
                : "pas encore cherchées"}
            </small>
          </div>
        </div>
      </div>
      <div className="grille">
        <div className="pile">
          {ouvertes.length > 0 && (
            <Panneau titre="État des affaires" action={<a href="#affaires">Toutes les affaires</a>} nu>
              <ul className="mes-affaires">
                {recentes.slice(0, AFFAIRES_VUES).map((a) => (
                  <LigneDAffaire key={a.id} affaire={a} suivie={suivies.get(a.id)} />
                ))}
              </ul>
            </Panneau>
          )}
          {operations && (
            <Panneau titre={`Travail des moteurs, ${operations.jours} derniers jours`} action={<a href="#analyses">Toutes les analyses</a>} nu>
              <FriseDesOperations vue={operations} references={references} />
            </Panneau>
          )}
        </div>
        <div className="pile">
          <Panneau titre="En ce moment">
            {encours.length === 0 ? (
              <p className="aide">Aucune analyse en cours.</p>
            ) : (
              <ul className="travaux">
                {encours.slice(0, 5).map((a) => {
                  const operation = operations?.operations.find((o) => o.id === a.id);
                  const usuel = operations && habitude(operations.operations, a.outil);
                  return (
                    <li key={a.id} className={a.etat}>
                      <a href={`#${a.affaire_id}/preuves`}>
                        <strong>{nommerOutil(a.outil)}</strong>
                        {a.etat === "en_cours" ? <span className="mono"><Depuis instant={operation?.debut ?? a.demandee_le} /></span> : <EtatAnalyse analyse={a} />}
                      </a>
                      <small className="mono">{preuves.get(a.preuve_id) ?? references.get(a.affaire_id)}</small>
                      {a.etat === "en_cours" && <div className="balayage" />}
                      {usuel && <small>D'habitude {usuel}, selon la taille</small>}
                    </li>
                  );
                })}
              </ul>
            )}
            {operations && (
              <details className="plus">
                <summary>
                  {muets.length
                    ? `${muets.length} ${muets.length > 1 ? "moteurs muets" : "moteur muet"} sur ${operations.moteurs.length}`
                    : `Les ${operations.moteurs.length} moteurs répondent`}
                </summary>
                <div className="moteurs">
                  {operations.moteurs.map((m) => (
                    <Pastille
                      key={m.outil}
                      ton={m.vie === "occupe" ? "vif" : m.vie === "pret" ? "succes" : "incident"}
                      icone={m.vie === "occupe" ? undefined : m.vie === "pret" ? Check : CircleAlert}
                    >
                      {nommerOutil(m.outil)}
                      {m.vie !== "pret" && (m.vie === "occupe" ? <span className="cache">, au travail</span> : ", muet")}
                    </Pastille>
                  ))}
                </div>
              </details>
            )}
          </Panneau>
          {!!registre?.gestes.length && (
            <Panneau titre="Activité récente">
              <ol className="fil-gestes">
                {regrouper(registre.gestes).slice(0, 7).map(({ g, n }) => (
                  <li key={g.sequence} className={g.action.startsWith("incident") ? "incident" : /preuve|copie|affaire/.test(g.action) ? "or" : undefined}>
                    <Icone de={dessinDuGeste(g.action)} />
                    <div>
                      <strong>{nommerAction(g.action)}{n > 1 && <span className="fois"> {n} fois</span>}</strong>
                      <small>
                        <a className="mono preuve" href={`#${g.affaire_id}/journal`}>{references.get(g.affaire_id)}</a>{" "}
                        <time dateTime={g.date_utc}>{formaterDate(g.date_utc)}</time>
                      </small>
                    </div>
                  </li>
                ))}
              </ol>
            </Panneau>
          )}
        </div>
      </div>
    </>
  );
}

/** Des gestes de même nature qui se suivent dans une affaire tiennent en une ligne. */
function regrouper(gestes: ActiviteDuRegistre["gestes"]) {
  const suite: { g: (typeof gestes)[number]; n: number }[] = [];
  for (const g of gestes) {
    const avant = suite.at(-1);
    if (avant && avant.g.action === g.action && avant.g.affaire_id === g.affaire_id) avant.n++;
    else suite.push({ g, n: 1 });
  }
  return suite;
}

function Barres({ valeurs }: { valeurs: number[] }) {
  const max = Math.max(1, ...valeurs);
  return (
    <span className="barres" role="img" aria-label={`Par jour : ${valeurs.join(", ")}`}>
      {valeurs.map((v, i) => (
        <i key={i} style={{ height: `${Math.max(8, (v / max) * 100)}%`, ...rang(i) }} title={`${v}`} />
      ))}
    </span>
  );
}

/** Une affaire : son état, ses alertes, et l'endroit où continuer. */
function LigneDAffaire({ affaire: a, suivie }: { affaire: ResumeAffaire; suivie?: Suivie }) {
  const graves = compterGraves(suivie?.alertes);
  const [quoi, bouton, vers, ton] = !a.preuves
    ? ["Aucune preuve déposée", "Déposer", "preuves"]
    : !suivie?.analyses
      ? ["Aucune analyse pour l'instant", "Analyser", "preuves"]
      : suivie.en_cours
        ? [`${compter(suivie.en_cours, "analyse")} en cours`, "Suivre", "preuves", "vif"]
        : suivie.echouees
          ? [compter(suivie.echouees, "analyse en échec", "analyses en échec"), "Reprendre", "analyses", "incident"]
          : [compter(suivie.constats, "constat à lire", "constats à lire"), "Lire", "comprendre"];
  return (
    <li>
      <a className="qui" href={`#${a.id}`}>
        <strong>{a.intitule}</strong>
        <small>
          <span className="mono preuve">{a.reference}</span>, {compter(a.preuves, "preuve")}
        </small>
      </a>
      <div className="etat-affaire">
        <span className={ton}>
          {ton === "incident" ? <Icone de={CircleAlert} /> : ton === "vif" && <span className="point" />} {quoi}
        </span>
        <BarreGravites gravites={suivie?.alertes ?? {}} />
        <small>
          {graves
            ? compter(graves, "alerte grave", "alertes graves")
            : suivie?.cherchees
              ? "Aucune alerte grave"
              : "Alertes pas encore cherchées"}
        </small>
      </div>
      <a className="action discret" href={`#${a.id}/${vers}`}>
        {bouton}
        <span className="cache"> {a.reference}</span>
      </a>
    </li>
  );
}

/** L'affaire la plus récente, à reprendre là où elle en est. */
function Reprendre({ affaire: a, suivie }: { affaire: ResumeAffaire; suivie?: Suivie }) {
  const [vue, setVue] = useState<{ affaire: Affaire; analyses: Analyse[] }>();
  useEffect(() => {
    let actuel = true;
    // Secondaire : la liste des affaires mène au même endroit.
    Promise.all([
      appeler<Affaire>("GET", `/affaires/${a.id}`),
      appeler<Analyse[]>("GET", `/analyses?affaire=${a.id}`),
    ]).then(
      ([affaire, analyses]) => actuel && setVue({ affaire, analyses }),
      () => undefined,
    );
    return () => {
      actuel = false;
    };
  }, [a.id, a.preuves, suivie?.derniere, suivie?.en_cours]);
  const graves = compterGraves(suivie?.alertes);
  return (
    <section className="reprendre" aria-label="Reprendre">
      <header>
        <div>
          <span className="mono preuve">{a.reference}</span>
          <h2>{a.intitule}</h2>
        </div>
        <a className="action discret" href={`#${a.id}`}>
          Ouvrir l'affaire
        </a>
      </header>
      {vue && <FriseDeLAffaire {...vue} />}
      <footer>
        <p>
          <strong>{nombre(suivie?.constats ?? 0)}</strong>{" "}
          {(suivie?.constats ?? 0) > 1 ? "constats relevés" : "constat relevé"}
          {graves > 0 && (
            <>
              , dont <strong className="incident">{compter(graves, "alerte grave", "alertes graves")}</strong>
            </>
          )}
        </p>
        {vue && <Suite {...vue} suivie={suivie} />}
      </footer>
    </section>
  );
}

function FriseDeLAffaire({ affaire, analyses }: { affaire: Affaire; analyses: Analyse[] }) {
  const { regles } = useAlertesGraves(affaire, analyses);
  if (!analyses.some((a) => a.constats))
    return <p className="aide sans-frise">La frise de l'affaire paraîtra ici dès qu'une analyse sera finie.</p>;
  return (
    <a className="lien-frise" href={`#${affaire.id}/comprendre`} title="Ouvrir l'investigation">
      <Frise
        affaire={affaire.id}
        moments={enMoments(regles ?? [])}
        version={analyses.filter((a) => a.constats).length}
        petite
      />
    </a>
  );
}

function Suite({ affaire, analyses, suivie }: { affaire: Affaire; analyses: Analyse[]; suivie?: Suivie }) {
  const { liens, rapport, lu } = useAvancement(affaire, analyses);
  const [tache] = tachesDeLAffaire({ affaire, analyses, suivie, liens, rapport });
  if (!lu || !tache) return null;
  return (
    <div className="suite-bord">
      <span>
        <small>Prochaine action</small>
        {tache.titre}
      </span>
      <a className="action" href={`#${affaire.id}/${tache.vers}`}>
        {tache.bouton}
      </a>
    </div>
  );
}

const dessinDuGeste = (action: string): LucideIcon =>
  action.startsWith("incident") ? CircleAlert
  : action.startsWith("analyse") ? ScanSearch
  : action.startsWith("lien") ? Waypoints
  : /preuve/.test(action) ? HardDrive
  : /copie/.test(action) ? Copy
  : /membre/.test(action) ? Users
  : /rapport|phrase/.test(action) ? FileText
  : FolderOpen;

const dernier = (activite: Activite | undefined, a: ResumeAffaire) =>
  activite?.affaires.find((x) => x.affaire_id === a.id)?.derniere ?? a.creee_le;
