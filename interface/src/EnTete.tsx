import { ArrowRight, Check, CircleCheck, Loader } from "lucide-react";
import type { ReactNode } from "react";
import { compterGraves, Icone } from "./composants";
import { Trace } from "./Sceau";
import { type Activite, type Affaire, type Analyse } from "./service";
import { compter, tachesDeLAffaire, useAvancement } from "./taches";

const etapes = { preuves: "Preuves", comprendre: "Investigation", rapport: "Rapport" };
type Etape = keyof typeof etapes;

/** Les trois étapes d'une affaire et sa prochaine action, en tête de chacun de ses écrans. */
export function EnTete(props: {
  affaire: Affaire;
  analyses: Analyse[];
  /** Les analyses ont été lues : sans elles, rien ne dit ce qui reste à faire. */
  pret: boolean;
  suivie?: Activite["affaires"][number];
  ecran: string;
  actions: ReactNode;
}) {
  const { affaire: a, analyses, ecran } = props;
  const { liens, rapport, lu } = useAvancement(a, analyses);

  const derniere = a.preuves.at(-1);
  const lues = a.preuves.filter((p) => analyses.some((x) => x.preuve_id === p.id && x.constats)).length;
  const graves = compterGraves(props.suivie?.alertes);
  const phrases = rapport?.phrases.length ?? 0;
  const [valide] = rapport?.valides ?? [];
  const details: Record<Etape, [string, boolean]> = {
    preuves: [
      a.preuves.length ? `${compter(a.preuves.length, "déposée")}, ${compter(lues, "analysée")}` : "aucune déposée",
      lues > 0 && lues === a.preuves.length,
    ],
    comprendre: [
      graves
        ? compter(graves, "alerte grave", "alertes graves")
        : props.suivie?.constats
          ? compter(props.suivie.constats, "constat")
          : lues ? "des résultats à lire" : "rien à lire encore",
      phrases > 0 && !liens?.attente,
    ],
    rapport: [
      rapport ? `${phrases ? compter(phrases, "phrase") : "aucune phrase"}${valide ? `, n° ${valide.numero} validé` : ""}` : "",
      !!valide,
    ],
  };
  const [suite] = tachesDeLAffaire({ affaire: a, analyses, suivie: props.suivie, liens, rapport });
  const actives = analyses.filter((x) => !x.finie_le).length;
  return (
    <div className="tete-affaire">
      <header>
        {derniere ? <Trace key={derniere.sha256} sha256={derniere.sha256} /> : <span />}
        <div className="qui">
          <span className="mono preuve">{a.reference}</span>
          <h1>{a.intitule}</h1>
        </div>
        <nav className="secondaire" aria-label="Suivi de l'affaire">
          {props.actions}
        </nav>
      </header>
      <nav className="chemin" aria-label="Étapes de l'affaire">
        {(Object.keys(etapes) as Etape[]).map((code, i) => {
          const [detail, fait] = details[code];
          return (
            <a
              key={code}
              href={`#${a.id}/${code}`}
              aria-current={ecran === code ? "step" : undefined}
              className={fait ? "fait" : undefined}
            >
              <i aria-hidden="true">{fait ? <Icone de={Check} /> : i + 1}</i>
              <span>
                <strong>{etapes[code]}</strong> <small>{detail}</small>
              </span>
            </a>
          );
        })}
      </nav>
      {!props.pret || !lu ? (
        <div className="prochaine calme" />
      ) : suite ? (
        <div key={suite.titre} className={suite.echec ? "prochaine incident" : "prochaine"}>
          <Icone de={suite.icone} />
          <div>
            <small>Prochaine action</small>
            <strong>{suite.titre}</strong>
            <span>{suite.pourquoi}</span>
          </div>
          <a className="action" href={`#${a.id}/${suite.vers}`}>
            {suite.bouton}
            <Icone de={ArrowRight} />
          </a>
        </div>
      ) : (
        <div className="prochaine calme">
          <Icone de={actives ? Loader : CircleCheck} />
          <div>
            <strong>
              {a.statut === "cloturee"
                ? "Affaire clôturée"
                : actives
                  ? `${compter(actives, "analyse")} en cours`
                  : "Rien ne vous attend ici"}
            </strong>
            <span>
              {a.statut === "cloturee"
                ? "Tout reste lisible. Aucune preuve ni copie ne peut plus y être ajoutée."
                : actives
                  ? "Les résultats paraîtront dès qu'elles seront finies."
                  : "Ajoutez une preuve ou une phrase au rapport si l'enquête avance."}
            </span>
          </div>
        </div>
      )}
    </div>
  );
}
