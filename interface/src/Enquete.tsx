import { ListChecks, Search, Waypoints, X } from "lucide-react";
import { type KeyboardEvent, type ReactNode, useEffect, useMemo, useState } from "react";
import { dernieres, instant, Pages, texte } from "./Analyses";
import { CarteDesLiens } from "./CarteDesLiens";
import { Attente, Erreur, Gravite, Icone } from "./composants";
import { corriger, DetailLien, DetailPiste, DetailRegle, nommerRegle, type Regle } from "./Details";
import { insecables } from "./format";
import { Frise, type Moment, type Periode } from "./Frise";
import { lexique } from "./lexique";
import { genres } from "./Liens";
import { ParDate } from "./ParDate";
import { ParPreuve } from "./ParPreuve";
import { Recherche } from "./Recherche";
import {
  type Affaire, type Analyse, appeler, type ConstatDate, type Decision, type Lien, type Piste, type ResumeAlertes,
} from "./service";
import { compter } from "./taches";

/** Dix minutes de chaque côté d'un constat. */
const AUTOUR_MS = 600_000;
/** Assez pour commencer ; le reste se demande. */
const RANGS_VUS = 40;

/** Sur un écran étroit, le détail est sous la liste : on y descend après un choix. */
const descendre = () => {
  if (!matchMedia("(max-width: 1000px)").matches) return;
  const calme = matchMedia("(prefers-reduced-motion: reduce)").matches;
  setTimeout(() => document.querySelector(".d-corps")?.scrollIntoView({ behavior: calme ? "auto" : "smooth" }), 60);
};

const vues = [["", "À vérifier"], ["dates", "Par date"], ["preuve", "Par preuve"], ["liens", "Liens"]] as const;
const couper = (v: string) => (v.length > 40 ? `${v.slice(0, 20)}…${v.slice(-12)}` : v);

/** Les règles d'alerte critiques et élevées des dernières analyses, les plus graves d'abord. */
export function useAlertesGraves(affaire: Affaire, analyses: Analyse[]) {
  const [regles, setRegles] = useState<Regle[]>();
  const [erreur, setErreur] = useState<string>();
  const lues = dernieres(analyses).filter((a) => a.constats?.alerte);
  const cle = lues.map((a) => a.id).join();
  useEffect(() => {
    let actuel = true;
    Promise.all(
      lues.map(async (analyse) => {
        const preuve = affaire.preuves.find((p) => p.id === analyse.preuve_id);
        if (!preuve) return [];
        const { regles } = await appeler<ResumeAlertes>("GET", `/analyses/${analyse.id}/alertes`);
        return regles
          .filter((r) => r.gravite === "critical" || r.gravite === "high")
          .map((r) => ({
            ...r, analyse, preuve, premiere: corriger(r.premiere, preuve), derniere: corriger(r.derniere, preuve),
          }));
      }),
    ).then(
      (r) => {
        if (!actuel) return;
        const rang = (x: Regle) => (x.gravite === "critical" ? 0 : 1);
        setRegles(r.flat().sort((a, b) => rang(a) - rang(b) || b.nombre - a.nombre));
        setErreur(undefined);
      },
      (e: Error) => actuel && setErreur(e.message),
    );
    return () => {
      actuel = false;
    };
  }, [cle, affaire]);
  return { regles, erreur };
}

const cleDeRegle = (r: Regle) => `a ${r.analyse.id} ${r.gravite} ${r.regle}`;
export const enMoments = (regles: Regle[]): Moment[] =>
  regles.flatMap((r) =>
    r.premiere
      ? [{ cle: cleDeRegle(r), date: r.premiere, nom: lexique[r.regle]?.court ?? r.regle, gravite: r.gravite }]
      : [],
  );

/** Au-delà, on ne lit pas tout : la liste dit alors qu'elle est approchée. */
const PAGES_LUES = 5;

/** Combien de fois chaque règle a parlé dans le moment gardé, et quand d'abord. */
function useAlertesDuMoment(affaire: string, periode: Periode | undefined, version: unknown) {
  const [vues, setVues] = useState<{ periode: Periode; regles?: Map<string, { nombre: number; premiere: string }> }>();
  useEffect(() => {
    if (!periode) return;
    let actuel = true;
    const lire = async (page: number) => {
      const demande = new URLSearchParams({
        affaire, type: "alerte", page: String(page),
        debut: new Date(periode[0]).toISOString(), fin: new Date(periode[1]).toISOString(),
      });
      return appeler<{ total: number; par_page: number; constats: ConstatDate[] }>("GET", `/recherche?${demande}`);
    };
    void (async () => {
      const tete = await lire(0);
      const pages = Math.ceil(tete.total / tete.par_page);
      if (pages > PAGES_LUES) return undefined;
      const suite = await Promise.all(Array.from({ length: Math.max(0, pages - 1) }, (_, i) => lire(i + 1)));
      const regles = new Map<string, { nombre: number; premiere: string }>();
      for (const c of [tete, ...suite].flatMap((r) => r.constats)) {
        const cle = `a ${c.analyse_id} ${texte(c.donnees.gravite)} ${texte(c.donnees.regle)}`;
        const deja = regles.get(cle);
        const date = c.date ?? "";
        regles.set(cle, { nombre: (deja?.nombre ?? 0) + 1, premiere: deja && deja.premiere < date ? deja.premiere : date });
      }
      return regles;
    })().then(
      (regles) => actuel && setVues({ periode, regles }),
      () => actuel && setVues({ periode }),
    );
    return () => {
      actuel = false;
    };
  }, [affaire, periode, version]);
  return periode && vues?.periode === periode ? vues : undefined;
}

interface ReponseLiens {
  a_relever: number;
  total: number;
  par_page: number;
  liens: Lien[];
}

/** Les liens d'une affaire. Relit seul tant que des éléments restent à relever. */
function useLiens(affaire: Affaire, version: unknown, page: number, avis = "") {
  const [vue, setVue] = useState<ReponseLiens>();
  const [erreur, setErreur] = useState<string>();
  const relecture = !!vue?.a_relever;
  useEffect(() => {
    let actuel = true;
    const demande = new URLSearchParams({ affaire: affaire.id, page: String(page) });
    if (avis) demande.set("avis", avis);
    const lire = () =>
      void appeler<ReponseLiens>("GET", `/liens?${demande}`).then(
        (r) => actuel && (setVue(r), setErreur(undefined)),
        (e: Error) => actuel && setErreur(e.message),
      );
    lire();
    const suivi = relecture ? setInterval(lire, 4000) : undefined;
    return () => {
      actuel = false;
      clearInterval(suivi);
    };
  }, [affaire, version, page, avis, relecture]);
  return { vue, erreur };
}

type Element =
  | { cle: string; genre: "alerte"; regle: Regle }
  | { cle: string; genre: "piste"; piste: Piste }
  | { cle: string; genre: "lien"; lien: Lien };

let demandee: string | undefined;
/** Le prochain écran d'investigation s'ouvrira sur cette règle : on arrive sur l'alerte qu'on a touchée. */
export const ouvrirSur = (regle: Regle) => void (demandee = cleDeRegle(regle));

/** Étape 2 : la frise en haut, la liste à gauche, ce qu'on a choisi à droite. Rien ne change de page. */
export function Enquete(props: {
  affaire: Affaire;
  analyses: Analyse[];
  /** Une façon de lire, puis la preuve choisie : elles sont dans l'adresse. */
  vue?: string;
  choisie?: string;
  /** La phrase en cours d'écriture, à côté de ce qu'elle cite. */
  tiroir: ReactNode;
  donner?: (lien: Lien, decision: Decision) => void;
}) {
  const { affaire, analyses } = props;
  const vue = vues.some(([code]) => code === props.vue) ? (props.vue ?? "") : "";
  const [question, setQuestion] = useState(false);
  const [choisi, setChoisi] = useState(() => demandee);
  useEffect(() => void (demandee = undefined), []);
  const [periode, setPeriode] = useState<Periode>();
  const [pistes, setPistes] = useState<Piste[]>();
  const [erreurPistes, setErreurPistes] = useState<string>();
  const finies = analyses.filter((a) => a.constats).length;
  const { regles, erreur } = useAlertesGraves(affaire, analyses);
  const aJuger = useLiens(affaire, finies, 0, "aucun");
  useEffect(() => {
    let actuel = true;
    appeler<Piste[]>("GET", `/pistes?${new URLSearchParams({ affaire: affaire.id })}`).then(
      (r) => actuel && (setPistes(r), setErreurPistes(undefined)),
      (e: Error) => actuel && setErreurPistes(e.message),
    );
    return () => {
      actuel = false;
    };
  }, [affaire, finies]);
  const moments = useMemo(() => enMoments(regles ?? []), [regles]);
  const aller = (suite: string) => {
    setQuestion(false);
    window.location.hash = [affaire.id, "comprendre", suite].filter(Boolean).join("/");
  };
  const enAttente = aJuger.vue?.total ?? 0;
  return (
    <div className={props.tiroir ? "enquete avec-tiroir" : "enquete"}>
      <div className="e-corps">
        <div className="barre-vues">
          <nav aria-label="Façons de lire les résultats">
            {vues.map(([code, nom]) => (
              <a
                key={code}
                href={`#${affaire.id}/comprendre${code && `/${code}`}`}
                aria-current={!question && code === vue ? "page" : undefined}
                onClick={() => setQuestion(false)}
              >
                {nom}
                {code === "liens" && enAttente > 0 && (
                  <b>
                    {enAttente}
                    <span className="cache"> à juger</span>
                  </b>
                )}
              </a>
            ))}
          </nav>
          <button className="chercher" aria-expanded={question} onClick={() => setQuestion(!question)}>
            <Icone de={question ? X : Search} />
            {question ? "Fermer la recherche" : "Interroger l'affaire"}
          </button>
        </div>
        {question ? (
          <div className="panneau pose-question">
            <Recherche affaire={affaire.id} preuves={affaire.preuves} />
          </div>
        ) : (
          <>
            {(vue === "" || vue === "dates") && (
              <Frise
                affaire={affaire.id}
                moments={moments}
                choisi={vue ? undefined : choisi}
                choisir={(cle) => {
                  setChoisi(cle);
                  if (vue) aller("");
                  descendre();
                }}
                periode={periode}
                borner={setPeriode}
                version={`${finies} ${affaire.preuves.map((p) => p.avance_s).join()}`}
              />
            )}
            {vue === "" && (
              <AVerifier
                affaire={affaire}
                regles={regles}
                pistes={pistes}
                liens={aJuger.vue?.liens}
                erreurs={[erreur, erreurPistes, aJuger.erreur]}
                cherchees={dernieres(analyses).some((a) => a.constats && ["hayabusa", "suricata"].includes(a.outil))}
                finies={finies}
                periode={periode}
                toutMontrer={() => setPeriode(undefined)}
                choisi={choisi}
                choisir={setChoisi}
                autour={(date) => {
                  setPeriode([Date.parse(date) - AUTOUR_MS, Date.parse(date) + AUTOUR_MS]);
                  aller("dates");
                }}
                donner={props.donner}
              />
            )}
            {vue === "dates" && (
              <ParDate affaire={affaire} periode={periode} version={finies} descendre={descendre} />
            )}
            {vue === "preuve" && <ParPreuve affaire={affaire} analyses={analyses} choisie={props.choisie} />}
            {vue === "liens" && <VueLiens affaire={affaire} version={finies} donner={props.donner} />}
          </>
        )}
      </div>
      {props.tiroir && (
        <aside className="tiroir" aria-label="Phrase du rapport">
          {props.tiroir}
        </aside>
      )}
    </div>
  );
}

/** Ce qui mérite l'attention d'abord : alertes graves, pistes, liens à juger. */
function AVerifier(props: {
  affaire: Affaire;
  regles?: Regle[];
  pistes?: Piste[];
  liens?: Lien[];
  erreurs: (string | undefined)[];
  /** Un moteur qui cherche des alertes a fini au moins une fois. */
  cherchees: boolean;
  finies: number;
  periode?: Periode;
  toutMontrer: () => void;
  choisi?: string;
  choisir: (cle: string) => void;
  autour: (date: string) => void;
  donner?: (lien: Lien, decision: Decision) => void;
}) {
  const { affaire, regles, pistes, liens, periode, choisi } = props;
  const [tout, setTout] = useState(false);
  const duMoment = useAlertesDuMoment(affaire.id, periode, props.finies);
  const exactes = duMoment?.regles;
  const elements = useMemo<Element[]>(() => {
    const dedans = (de?: string | null, a?: string | null) =>
      !periode || (!!de && Date.parse(de) < periode[1] && Date.parse(a ?? de) >= periode[0]);
    return [
      ...(regles ?? [])
        .filter((r) => (exactes ? exactes.has(cleDeRegle(r)) : dedans(r.premiere, r.derniere)))
        .map((regle) => ({ cle: cleDeRegle(regle), genre: "alerte" as const, regle })),
      ...(pistes ?? [])
        .filter((p) => p.constats.some((c) => dedans(c.date)))
        .map((piste) => ({ cle: `p ${piste.code} ${piste.verifier} ${piste.raison}`, genre: "piste" as const, piste })),
      ...(liens ?? [])
        .filter((l) => l.sources.some((s) => dedans(s.premiere, s.derniere)))
        .map((lien) => ({ cle: `l ${lien.genre} ${lien.valeur}`, genre: "lien" as const, lien })),
    ];
  }, [regles, pistes, liens, periode, exactes]);
  const erreurs = props.erreurs.filter(Boolean);
  const attend = (!(regles && pistes && liens) && !erreurs.length) || (!!periode && !duMoment);
  if (attend) return <Attente />;
  const courant = elements.find((e) => e.cle === choisi) ?? elements[0];
  const deGenre = <G extends Element["genre"]>(genre: G) =>
    elements.filter((e): e is Extract<Element, { genre: G }> => e.genre === genre);
  const alertes = deGenre("alerte");
  const fois = (e: (typeof alertes)[number]) => exactes?.get(e.cle)?.nombre ?? e.regle.nombre;
  const enTout = alertes.reduce((somme, e) => somme + fois(e), 0);
  /** La période a trop d'alertes pour les compter : ne pas annoncer un total faux. */
  const approchees = !!periode && !exactes;
  // Celle qu'on lit reste dans la liste, même choisie sur la frise.
  const montrees = tout ? alertes : alertes.filter((e, i) => i < RANGS_VUS || e === courant);
  /** Les flèches passent d'une ligne à l'autre, comme dans une boîte de courrier. */
  const parcourir = (e: KeyboardEvent<HTMLDivElement>) => {
    const pas = { ArrowDown: 1, ArrowUp: -1 }[e.key];
    if (!pas) return;
    const rangs = [...e.currentTarget.querySelectorAll<HTMLElement>("button.rang")];
    const suivant = rangs[rangs.indexOf(document.activeElement as HTMLElement) + pas];
    if (!suivant || !rangs.includes(document.activeElement as HTMLElement)) return;
    e.preventDefault();
    suivant.focus();
    suivant.click();
  };
  const rang = (e: Element, signe: ReactNode, titre: ReactNode, detail: ReactNode, fin?: ReactNode) => (
    <li key={e.cle}>
      <button
        className="rang"
        aria-current={e === courant || undefined}
        onClick={() => {
          props.choisir(e.cle);
          descendre();
        }}
      >
        {signe}
        <span className="r-texte">
          <strong>{titre}</strong>
          <small>{detail}</small>
        </span>
        <span className="r-fin">{fin}</span>
      </button>
    </li>
  );
  return (
    <>
      {erreurs.map((m) => (
        <Erreur key={m} message={m} />
      ))}
      {!courant ? (
        <div className="panneau vide">
          {periode ? (
            <>
              <p>Rien à vérifier dans cette période.</p>
              <button className="discret" onClick={props.toutMontrer}>
                Montrer toute la période
              </button>
            </>
          ) : !props.finies ? (
            <>
              <p>Rien à lire pour l'instant. Les résultats paraîtront ici dès qu'une analyse sera finie.</p>
              <a className="action" href={`#${affaire.id}/preuves`}>
                Aller aux preuves
              </a>
            </>
          ) : (
            <>
              <p>
                {props.cherchees
                  ? "Aucune alerte grave, aucune piste et aucun lien à juger. Cela ne prouve pas qu'il ne s'est rien passé : lisez aussi ce que les preuves contiennent."
                  : "Aucun moteur qui cherche des alertes n'a encore lu ces preuves. Leur contenu se lit déjà, preuve par preuve."}
              </p>
              <a className="action" href={`#${affaire.id}/comprendre/preuve`}>
                Lire par preuve
              </a>
            </>
          )}
        </div>
      ) : (
        <div className="maitre-detail">
          <div className="maitre" onKeyDown={parcourir}>
            {alertes.length > 0 && (
              <>
                <Groupe
                  nom="Alertes graves"
                  n={`${approchees ? "" : `${enTout.toLocaleString("fr")}, réunies en `}${compter(alertes.length, "type")}`}
                  aide={approchees ? "Types proches de cette période. Les nombres comptent toute l'affaire." : exactes ? "Dans la période choisie." : "Un outil a reconnu un signe d'attaque."}
                />
                <ul>
                  {montrees.map((e) =>
                    rang(
                      e,
                      <Gravite code={e.regle.gravite} />,
                      nommerRegle(e.regle.regle),
                      <span className="mono">{lexique[e.regle.regle] ? e.regle.regle : e.regle.preuve.nom}</span>,
                      <>
                        <b>{fois(e).toLocaleString("fr")}</b>
                        <time>{instant(exactes?.get(e.cle)?.premiere ?? e.regle.premiere).slice(0, 10)}</time>
                      </>,
                    ),
                  )}
                </ul>
                {montrees.length < alertes.length && (
                  <button className="nu suite-liste" onClick={() => setTout(true)}>
                    Afficher les {compter(alertes.length - montrees.length, "autre type", "autres types")}
                  </button>
                )}
              </>
            )}
            {deGenre("piste").length > 0 && (
              <>
                <Groupe
                  nom="Pistes"
                  n={deGenre("piste").length}
                  aide="Des vérifications proposées par des règles fixes."
                />
                <ul>
                  {deGenre("piste").map((e) =>
                    rang(
                      e,
                      <span className="genre-rang">
                        <Icone de={ListChecks} />
                        Piste
                      </span>,
                      insecables(e.piste.verifier),
                      insecables(e.piste.raison),
                      <b>{e.piste.constats.length}</b>,
                    ),
                  )}
                </ul>
              </>
            )}
            {deGenre("lien").length > 0 && (
              <>
                <Groupe nom="Liens à juger" n={deGenre("lien").length} aide="Le même élément est dans plusieurs preuves." />
                <ul>
                  {deGenre("lien").map((e) =>
                    rang(
                      e,
                      <span className="genre-rang">
                        <Icone de={Waypoints} />
                        Lien
                      </span>,
                      <span className="mono">{couper(e.lien.noms[0] ?? e.lien.valeur)}</span>,
                      `${genres[e.lien.genre].nom}, dans ${compter(new Set(e.lien.sources.map((s) => s.preuve_id)).size, "preuve")}`,
                    ),
                  )}
                </ul>
              </>
            )}
            <p className="aide bas-de-liste">
              Les alertes moins graves sont dans <a href={`#${affaire.id}/comprendre/preuve`}>Par preuve</a>.
            </p>
          </div>
          <div className="d-corps" key={courant.cle}>
            {courant.genre === "alerte" && (
              <DetailRegle regle={courant.regle} affaire={affaire.id} autour={props.autour} />
            )}
            {courant.genre === "piste" && <DetailPiste piste={courant.piste} affaire={affaire} />}
            {courant.genre === "lien" && <DetailLien lien={courant.lien} affaire={affaire} donner={props.donner} />}
          </div>
        </div>
      )}
    </>
  );
}

function Groupe({ nom, aide, n }: { nom: string; aide: string; n: number | string }) {
  return (
    <h2 className="groupe">
      {nom} <b>{n.toLocaleString("fr")}</b>
      <small>{aide}</small>
    </h2>
  );
}

/** Ce que les preuves ont en commun : la carte, la liste, et la fiche de l'élément choisi. */
function VueLiens(props: { affaire: Affaire; version: unknown; donner?: (lien: Lien, decision: Decision) => void }) {
  const { affaire } = props;
  const [page, setPage] = useState(0);
  const { vue, erreur } = useLiens(affaire, props.version, page);
  const [cle, setCle] = useState<string>();
  if (!vue) return erreur ? <Erreur message={erreur} /> : <Attente />;
  const cleDe = (l: Lien) => `${l.genre} ${l.valeur}`;
  const lien = vue.liens.find((l) => cleDe(l) === cle) ?? vue.liens.find((l) => !l.avis) ?? vue.liens[0];
  const choisir = (l: Lien) => {
    setCle(cleDe(l));
    descendre();
  };
  const releve = vue.a_relever > 0 && (
    <p role="status" className="aide bas-de-liste">
      Relevé des éléments en cours : {compter(vue.a_relever, "analyse")} à lire. La liste se complète seule.
    </p>
  );
  if (!lien)
    return (
      <div className="panneau vide">
        {releve || (
          <p>
            Aucun lien proposé entre les preuves de l'affaire. Il en faut au moins deux, déjà analysées, avec un élément
            commun qui ne soit pas banal.
          </p>
        )}
        <a href={`#${affaire.id}/liens`}>Montrer aussi les éléments communs trop banals</a>
      </div>
    );
  return (
    <div className="maitre-detail liens-vue">
      <div className="maitre">
        <h2 className="groupe">
          Ce que vos preuves ont en commun <b>{vue.total.toLocaleString("fr")}</b>
          <a href={`#${affaire.id}/liens`}>Tous les filtres</a>
        </h2>
        <Erreur message={erreur} />
        {releve}
        <CarteDesLiens
          liens={vue.liens}
          noms={new Map(affaire.preuves.map((p) => [p.id, p.nom]))}
          genre={(g) => genres[g].nom}
          ouvrir={choisir}
          choisi={lien.valeur}
        />
        <ul className="liste-liens">
          {vue.liens.map((l) => (
            <li key={cleDe(l)}>
              <button className="rang" aria-current={l === lien || undefined} onClick={() => choisir(l)}>
                <span className="genre-rang">{genres[l.genre].nom}</span>
                <span className="r-texte">
                  <strong className="mono">{couper(l.noms[0] ?? l.valeur)}</strong>
                </span>
                <span className="r-fin">
                  <small>
                    {!l.avis ? "à juger" : l.avis.change ? "à relire" : l.avis.decision === "confirme" ? "confirmé" : "rejeté"}
                  </small>
                </span>
              </button>
            </li>
          ))}
        </ul>
        {vue.total > vue.par_page && (
          <div className="bas-de-liste">
            <Pages {...vue} page={page} aller={setPage} />
          </div>
        )}
      </div>
      <div className="d-corps" key={cleDe(lien)}>
        <DetailLien lien={lien} affaire={affaire} donner={props.donner} />
      </div>
    </div>
  );
}
