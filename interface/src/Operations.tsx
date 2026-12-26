import { CircleAlert } from "lucide-react";
import { useState } from "react";
import { nommerOutil } from "./Analyses";
import { EtatAnalyse, Pastille } from "./composants";
import { formaterAttente, formaterDate } from "./format";
import type { Operations } from "./service";

type Operation = Operations["operations"][number];

const JOUR = 86_400_000;
const nommerJour = new Intl.DateTimeFormat("fr", { day: "numeric", month: "short" });
const RANG = 17;

/** Le temps qu'un moteur prend d'habitude : la médiane de ses analyses réussies. Rien en dessous de
 * trois, un seul cas ne fait pas une habitude. */
export function habitude(operations: Operation[], outil: string): string | undefined {
  const durees = operations
    .filter((o) => o.outil === outil && o.debut && o.fin && (o.etat === "terminee" || o.etat === "partielle"))
    .map((o) => Date.parse(o.fin!) - Date.parse(o.debut!))
    .sort((a, b) => a - b);
  if (durees.length < 3) return undefined;
  return formaterAttente((durees[Math.floor(durees.length / 2)] ?? 0) / 1000);
}

const dureeDe = (o: Operation, maintenant: number) =>
  o.debut ? formaterAttente(((o.fin ? Date.parse(o.fin) : maintenant) - Date.parse(o.debut)) / 1000) : undefined;

/** Ce que chaque moteur a fait ces derniers jours, sur un même axe. */
export function FriseDesOperations(props: { vue: Operations; references: Map<string, string> }) {
  const { vue, references } = props;
  const [visee, setVisee] = useState<Operation>();
  const fin = Date.parse(vue.maintenant);
  const debut = fin - vue.jours * JOUR;
  const place = (t: number) => ((Math.max(debut, t) - debut) / (fin - debut)) * 100;
  const bornes = (o: Operation): [number, number] => [
    Date.parse(o.debut ?? o.finie_le ?? o.demandee_le),
    o.fin ? Date.parse(o.fin) : fin,
  ];
  const jours: Date[] = [];
  const minuit = new Date(debut);
  minuit.setHours(24, 0, 0, 0);
  for (; minuit.getTime() < fin; minuit.setDate(minuit.getDate() + 1)) jours.push(new Date(minuit));

  const pistes = vue.moteurs
    .map(({ outil }) => {
      const rangees: number[] = [];
      const barres = vue.operations
        .filter((o) => o.outil === outil && bornes(o)[1] > debut)
        .sort((a, b) => bornes(a)[0] - bornes(b)[0])
        .map((o) => {
          const [de, a] = bornes(o);
          // Deux travaux au même moment se superposeraient : le second descend d'un rang.
          const large = Math.max(a, de + (fin - debut) / 120);
          let rang = rangees.findIndex((libre) => libre <= de);
          if (rang < 0) rang = rangees.length;
          rangees[rang] = large;
          return { o, rang, gauche: place(de), largeur: place(a) - place(de) };
        });
      return { outil, barres, rangs: Math.max(1, rangees.length) };
    })
    // L'extraction d'un fichier est rare : sa ligne ne paraît que si elle a servi.
    .filter((p) => p.outil !== "extraction" || p.barres.length > 0);

  return (
    <div className="operations">
      {pistes.map((p) => (
        <div className="rangee" key={p.outil}>
          <span>
            {vue.moteurs.find((m) => m.outil === p.outil)?.vie === "muet" ? (
              <Pastille ton="incident" icone={CircleAlert}>{nommerOutil(p.outil)}, muet</Pastille>
            ) : vue.moteurs.find((m) => m.outil === p.outil)?.vie === "occupe" ? (
              <Pastille ton="vif">{nommerOutil(p.outil)}</Pastille>
            ) : (
              nommerOutil(p.outil)
            )}
          </span>
          <div className="piste" style={{ minHeight: p.rangs * RANG + 4 }}>
            {jours.map((j) => (
              <i key={j.getTime()} style={{ left: `${place(j.getTime())}%` }} />
            ))}
            {p.barres.map(({ o, rang, gauche, largeur }) => (
              <a
                key={o.id}
                className={o.etat}
                href={`#${o.affaire_id}/analyses${["terminee", "partielle"].includes(o.etat) ? `/${o.id}` : ""}`}
                aria-label={`${nommerOutil(o.outil)}, ${references.get(o.affaire_id) ?? ""}, demandée le ${formaterDate(o.demandee_le)}`}
                style={{ left: `min(${gauche}%, 100% - 5px)`, width: `${largeur}%`, top: rang * RANG + 5 }}
                onPointerEnter={() => setVisee(o)}
                onPointerLeave={() => setVisee(undefined)}
                onFocus={() => setVisee(o)}
                onBlur={() => setVisee(undefined)}
              />
            ))}
            {visee?.outil === p.outil && (
              <div
                className="bulle"
                style={{
                  top: "100%",
                  ...(place(bornes(visee)[0]) < 60
                    ? { left: `${place(bornes(visee)[0])}%` }
                    : { right: `${100 - place(bornes(visee)[1])}%` }),
                }}
              >
                <strong>{nommerOutil(visee.outil)}</strong>{" "}
                <span className="mono preuve">{references.get(visee.affaire_id)}</span>
                <br />
                <EtatAnalyse analyse={{ etat: visee.etat, finie_le: visee.finie_le, annulee_le: null }} />
                <br />
                <small>
                  {visee.debut
                    ? `Commencée le ${formaterDate(visee.debut)}, ${dureeDe(visee, fin)}`
                    : `Demandée le ${formaterDate(visee.demandee_le)}`}
                </small>
              </div>
            )}
          </div>
        </div>
      ))}
      <div className="rangee">
        <span />
        <div className="axe">
          {jours.map((j) => (
            <span
              key={j.getTime()}
              className={place(j.getTime()) > 88 ? "tard" : undefined}
              // Le dernier jour se décale juste assez pour rester dans l'axe.
              style={{ left: `min(${place(j.getTime())}%, 100% - 3.2rem)` }}
            >
              {nommerJour.format(j)}
            </span>
          ))}
          <span className="maintenant">maintenant</span>
        </div>
      </div>
      <ul className="legende">
        <li>
          <i /> finie
        </li>
        <li>
          <i className="vif" /> en cours
        </li>
        <li>
          <i className="incident" /> échouée
        </li>
      </ul>
    </div>
  );
}
