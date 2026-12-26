import {
  CircleAlert, Copy, FileText, FolderOpen, HardDrive, type LucideIcon, ScanSearch, Users, Waypoints,
} from "lucide-react";
import { type ReactNode, useEffect, useMemo, useState } from "react";
import { nommerOutil } from "./Analyses";
import {
  Attente, BarreGravites, compterGraves, Depuis, Erreur, EtatAnalyse, Gravite, type Gravites, Icone, rang, Titre,
} from "./composants";
import { nommerRegle, type Regle } from "./Details";
import { enMoments, ouvrirSur, useAlertesGraves } from "./Enquete";
import { formaterDate, nommerAction } from "./format";
import { Frise, type Periode } from "./Frise";
import { nombre, OuvrirUneAffaire } from "./Listes";
import { FriseDesOperations, habitude } from "./Operations";
import { Trace } from "./Sceau";
import {
  type Activite, type ActiviteDuRegistre, type Affaire, type Analyse, appeler, type Operations, type ResumeAffaire,
} from "./service";
import { glisser } from "./mouvement";
import { compter, tachesDeLAffaire, useAvancement } from "./taches";

type Suivie = Activite["affaires"][number];
const AFFAIRES_VUES = 6;
const CLE_SUIVIE = "forensicx-affaire-suivie";
const ALERTES_VUES = 5;
const SCELLES_VUS = 3;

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
  const [choisie, setChoisie] = useState(() => {
    try { return localStorage.getItem(CLE_SUIVIE) ?? undefined; } catch { return undefined; }
  });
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
  const courante = recentes.find((a) => a.id === choisie) ?? recentes[0];
  const jours = operations && Array.from({ length: operations.jours }, (_, i) => {
    const fin = Date.parse(operations.maintenant) - (operations.jours - 1 - i) * 86_400_000;
    return operations.operations.filter((o) => {
      const t = Date.parse(o.demandee_le);
      return t <= fin && t > fin - 86_400_000;
    }).length;
  });
  const suivre = (id: string) => {
    try { localStorage.setItem(CLE_SUIVIE, id); } catch { /* le choix vaut pour cette visite */ }
    glisser(() => setChoisie(id));
  };
  return (
    <div className="console">
      {/* L'en-tête de la page dit déjà son nom : ici, il ne sert qu'aux lecteurs d'écran. */}
      <h1 className="cache">Tableau de bord</h1>
      <header className="barre-console">
        {recentes.length > 1 && (
          <div className="choix-affaire" role="group" aria-label="Affaire suivie">
            {recentes.slice(0, AFFAIRES_VUES).map((a) => (
              <button key={a.id} aria-pressed={a === courante} title={a.intitule} onClick={() => suivre(a.id)}>
                {a.reference}
              </button>
            ))}
          </div>
        )}
        {ouvrir}
      </header>
      <Erreur message={props.erreur} />
      {muets.map((m) => (
        <p className="erreur" role="alert" key={m.outil}>
          Le moteur {nommerOutil(m.outil)} ne répond plus. Ses analyses attendent : prévenez la personne qui administre le serveur.
        </p>
      ))}
      {courante ? (
        <AffaireSuivie key={courante.id} affaire={courante} suivie={suivies.get(courante.id)}>
          <section className="mesures" aria-label="Toutes les affaires, en chiffres">
            <a href="#affaires">
              <span>Affaires ouvertes</span>
              <Valeur n={ouvertes.length} />
              <small>{cloturees ? compter(cloturees, "clôturée") : "aucune clôturée"}</small>
            </a>
            <a href="#preuves">
              <span>Preuves au coffre</span>
              <Valeur n={nombrePreuves} />
              <small>originaux gardés à part</small>
            </a>
            <div>
              <span>Alertes graves</span>
              <Valeur n={compterGraves(gravites)} />
              <small>
                {activite?.affaires.some((a) => a.cherchees)
                  ? `dont ${compter(critiques, "critique")}`
                  : "pas encore cherchées"}
              </small>
            </div>
            <a href="#analyses">
              <span>{operations ? `Analyses en ${operations.jours} jours` : "Analyses"}</span>
              {operations ? <Valeur n={operations.operations.length} /> : <strong>…</strong>}
              {jours && <Barres valeurs={jours} />}
            </a>
          </section>
        </AffaireSuivie>
      ) : (
        <p className="vide">Toutes les affaires sont clôturées. Elles restent lisibles.</p>
      )}

      <div className="atelier">
        <section className="bloc moteurs-vifs" aria-label="Analyses et moteurs">
          <header>
            <h2>{encours.length ? `${compter(encours.length, "analyse")} en cours` : "Aucune analyse en cours"}</h2>
            {operations && (
              <small>
                {muets.length
                  ? `${compter(muets.length, "moteur muet", "moteurs muets")} sur ${operations.moteurs.length}`
                  : `Les ${operations.moteurs.length} moteurs répondent`}
              </small>
            )}
            <a href="#analyses">Toutes les analyses</a>
          </header>
          {encours.length > 0 && (
            <ul className="travaux">
              {encours.slice(0, 5).map((a) => {
                const operation = operations?.operations.find((o) => o.id === a.id);
                const usuel = operations && habitude(operations.operations, a.outil);
                return (
                  <li key={a.id} className={a.etat}>
                    <a href={`#${a.affaire_id}/preuves`}>
                      <strong>{nommerOutil(a.outil)}</strong>
                      <small className="mono">{preuves.get(a.preuve_id) ?? references.get(a.affaire_id)}</small>
                    </a>
                    <Etapes etat={a.etat} />
                    <span className="duree-vive">
                      {a.etat === "en_cours" ? <span className="mono"><Depuis instant={operation?.debut ?? a.demandee_le} /></span> : <EtatAnalyse analyse={a} />}
                      {usuel && <small>D'habitude {usuel}, selon la taille</small>}
                    </span>
                  </li>
                );
              })}
            </ul>
          )}
          {operations && <FriseDesOperations vue={operations} references={references} />}
        </section>
        {!!registre?.gestes.length && (
          <section className="bloc" aria-label="Derniers événements">
            <header>
              <h2>Derniers événements</h2>
              <small>inscrits au registre</small>
            </header>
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
          </section>
        )}
      </div>

      {ouvertes.length > 0 && (
        <section className="bloc" aria-label="État des affaires">
          <header>
            <h2>État des affaires</h2>
            <a href="#affaires">Toutes les affaires</a>
          </header>
          <ul className="mes-affaires">
            {recentes.slice(0, AFFAIRES_VUES).map((a) => (
              <LigneDAffaire key={a.id} affaire={a} suivie={suivies.get(a.id)} />
            ))}
          </ul>
        </section>
      )}
    </div>
  );
}

/** Un nombre. S'il change pour de vrai pendant qu'on regarde, il s'éclaire ; il ne défile jamais. */
function Valeur({ n }: { n: number }) {
  const [vu, setVu] = useState({ n, fois: 0 });
  if (vu.n !== n) setVu({ n, fois: vu.fois + 1 });
  return <strong key={vu.fois} className={vu.fois ? "changee" : undefined}>{nombre(n)}</strong>;
}

/** Où en est une analyse. Le moteur ne dit pas sa progression : l'écran montre l'étape, jamais un pourcentage. */
function Etapes({ etat }: { etat: Analyse["etat"] }) {
  const ici = etat === "en_attente" ? 0 : 1;
  return (
    <ol className="etapes-analyse">
      {["En attente", "En cours", "Résultats"].map((nom, i) => (
        <li key={nom} className={i < ici ? "faite" : i === ici ? "ici" : undefined} aria-current={i === ici ? "step" : undefined}>
          {nom}
        </li>
      ))}
    </ol>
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

/** L'affaire suivie : ses scellés, sa chronologie, ses alertes les plus graves, et la prochaine action. */
function AffaireSuivie({ affaire: a, suivie, children }: { affaire: ResumeAffaire; suivie?: Suivie; children: ReactNode }) {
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
  const scelles = [...(vue?.affaire.preuves ?? [])].sort((x, y) => y.deposee_le.localeCompare(x.deposee_le));
  return (
    <>
      <section className="scene" aria-label="Reprendre">
        <div className="scelles">
          {vue && scelles.length === 0 && <span className="sans-scelle">Aucune preuve</span>}
          {scelles.slice(0, SCELLES_VUS).map((p, i) => (
            <a key={p.id} href={`#${a.id}/preuves/${p.id}`} title={`${p.nom}, SHA-256 ${p.sha256}`}>
              <Trace sha256={p.sha256} large={i === 0} />
              <span className="cache">{p.nom}</span>
            </a>
          ))}
          {scelles.length > SCELLES_VUS && <a className="reste" href={`#${a.id}/preuves`}>+{scelles.length - SCELLES_VUS}</a>}
        </div>
        <div className="identite">
          <span className="mono preuve">{a.reference}</span>
          <h2><a href={`#${a.id}`} aria-label={`Ouvrir l'affaire ${a.intitule}`}>{a.intitule}</a></h2>
          <p>
            {compter(a.preuves, "preuve")}, <strong>{nombre(suivie?.constats ?? 0)}</strong>{" "}
            {(suivie?.constats ?? 0) > 1 ? "constats relevés" : "constat relevé"}
            {graves > 0 && (
              <>
                , dont <strong className="incident">{compter(graves, "alerte grave", "alertes graves")}</strong>
              </>
            )}
          </p>
        </div>
        {vue && <Suite {...vue} suivie={suivie} />}
      </section>
      <Investigation vue={vue} cherchees={!!suivie?.cherchees}>{children}</Investigation>
    </>
  );
}

/** La chronologie et les alertes de l'affaire : choisir une période sur l'une filtre les autres. */
function Investigation({ vue, cherchees, children }: { vue?: { affaire: Affaire; analyses: Analyse[] }; cherchees: boolean; children: ReactNode }) {
  const lue = vue?.analyses.some((x) => x.constats);
  return (
    <>
      {vue && lue ? (
        <Chronologie {...vue} cherchees={cherchees}>{children}</Chronologie>
      ) : (
        <>
          {vue ? (
            <p className="aide sans-frise">La chronologie de l'affaire paraîtra ici dès qu'une analyse sera finie.</p>
          ) : (
            <div className="frise ample vide-frise" />
          )}
          {children}
        </>
      )}
    </>
  );
}

function Chronologie({ affaire, analyses, cherchees, children }: { affaire: Affaire; analyses: Analyse[]; cherchees: boolean; children: ReactNode }) {
  const { regles, erreur } = useAlertesGraves(affaire, analyses);
  const [periode, setPeriode] = useState<Periode>();
  const moments = useMemo(() => enMoments(regles ?? []), [regles]);
  const dedans = (r: Regle) =>
    !periode || (!!r.premiere && Date.parse(r.premiere) < periode[1] && Date.parse(r.derniere ?? r.premiere) >= periode[0]);
  const vues = regles?.filter(dedans);
  const dates = (regles ?? []).flatMap((r) => [r.premiere, r.derniere]).filter((d) => !!d).map((d) => Date.parse(d!));
  const de = Math.min(...dates);
  const etendue = Math.max(1, Math.max(...dates) - de);
  const ouvrir = (r: Regle) => {
    ouvrirSur(r);
    window.location.hash = `${affaire.id}/comprendre`;
  };
  return (
    <>
      <Frise
        affaire={affaire.id}
        moments={moments}
        choisir={(cle) => {
          const r = regles?.find((x) => enMoments([x])[0]?.cle === cle);
          if (r) ouvrir(r);
        }}
        periode={periode}
        borner={setPeriode}
        version={analyses.filter((a) => a.constats).length}
        ample
      />
      <div className="lecture-console">
        <section className="bloc alertes" aria-label="Alertes importantes">
          <header>
            <h2>Alertes importantes</h2>
            {!!vues?.length && (
              <a href={`#${affaire.id}/comprendre`}>
                {periode ? `Les ${vues.length} de cette période` : `Les ${vues.length} types d'alerte`}
              </a>
            )}
          </header>
          <Erreur message={erreur} />
          {vues && vues.length === 0 && (
            <p className="aide">
              {periode ? "Aucune alerte grave dans cette période." : cherchees ? "Aucune alerte grave dans cette affaire." : "Aucun moteur n'a encore cherché d'alertes ici."}
            </p>
          )}
          <ol>
            {vues?.slice(0, ALERTES_VUES).map((r, i) => (
              <li key={`${r.analyse.id} ${r.gravite} ${r.regle}`} className={r.gravite} style={rang(i)}>
                <button onClick={() => ouvrir(r)}>
                  <Gravite code={r.gravite} />
                  <span className="quoi">
                    <strong>{nommerRegle(r.regle)}</strong>
                    <small className="mono">{r.preuve.nom}</small>
                  </span>
                  {r.premiere && (
                    <span className="etendue" title={`Du ${formaterDate(r.premiere)} au ${formaterDate(r.derniere ?? r.premiere)}`}>
                      <i style={{ left: `${((Date.parse(r.premiere) - de) / etendue) * 100}%`, width: `${((Date.parse(r.derniere ?? r.premiere) - Date.parse(r.premiere)) / etendue) * 100}%` }} />
                    </span>
                  )}
                  <span className="combien"><b>{nombre(r.nombre)}</b> <small>fois</small></span>
                </button>
              </li>
            ))}
          </ol>
        </section>
        {children}
      </div>
    </>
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
