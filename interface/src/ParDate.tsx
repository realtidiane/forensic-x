import { useEffect, useState } from "react";
import { instant, nommerType, Pages, texte } from "./Analyses";
import { decrire } from "./Chronologie";
import { Attente, Erreur, Gravite } from "./composants";
import { DetailConstat } from "./DetailConstat";
import { nommerRegle } from "./Details";
import { ecrireInstant } from "./format";
import type { Periode } from "./Frise";
import { Vignette } from "./Sceau";
import { type Affaire, appeler, type ConstatDate } from "./service";

/** Tout ce qui s'est passé, dans l'ordre, toutes preuves réunies. */
export function ParDate(props: {
  affaire: Affaire;
  periode?: Periode;
  /** Change quand une analyse finit. */
  version: unknown;
  descendre: () => void;
}) {
  const { affaire, version } = props;
  const [debut, fin] = props.periode ?? [];
  const [alertes, setAlertes] = useState(false);
  const [place, setPlace] = useState({ page: 0, debut, fin });
  const [vue, setVue] = useState<{ total: number; par_page: number; constats: ConstatDate[] }>();
  const [erreur, setErreur] = useState<string>();
  const [choisi, setLu] = useState<ConstatDate>();
  // Une autre période repart de la première page.
  const page = place.debut === debut && place.fin === fin ? place.page : 0;
  useEffect(() => {
    let actuel = true;
    const demande = new URLSearchParams({ affaire: affaire.id, page: String(page) });
    if (debut !== undefined && fin !== undefined) {
      demande.set("debut", new Date(debut).toISOString());
      demande.set("fin", new Date(fin).toISOString());
    }
    if (alertes) demande.set("type", "alerte");
    appeler<{ total: number; par_page: number; constats: ConstatDate[] }>(
      "GET",
      `/${alertes ? "recherche" : "chronologie"}?${demande}`,
    ).then(
      (r) => actuel && (setVue(r), setErreur(undefined)),
      (e: Error) => actuel && setErreur(e.message),
    );
    return () => {
      actuel = false;
    };
  }, [affaire.id, debut, fin, alertes, page, version]);
  if (!vue) return erreur ? <Erreur message={erreur} /> : <Attente />;
  const lu = choisi && vue.constats.includes(choisi) ? choisi : vue.constats[0];
  const preuveDe = (c: ConstatDate) => affaire.preuves.find((p) => p.id === c.preuve_id);
  let precedente = "";
  return (
    <div className="maitre-detail">
      <div className="maitre">
        <h2 className="groupe">
          {alertes ? "Alertes" : "Constats"} dans l'ordre <b>{vue.total.toLocaleString("fr")}</b>
          <small>Heures en UTC</small>
          <label className="inter">
            <input
              type="checkbox"
              checked={alertes}
              onChange={(e) => {
                setAlertes(e.target.checked);
                setPlace({ page: 0, debut, fin });
              }}
            />
            Alertes seulement
          </label>
        </h2>
        <Erreur message={erreur} />
        {vue.total === 0 && (
          <p className="vide">
            {debut === undefined
              ? "Rien à dater pour l'instant : les constats paraîtront ici quand une analyse sera finie."
              : "Aucun constat dans cette période. Élargissez la période sur la frise."}
          </p>
        )}
        <ol className="deroule">
          {vue.constats.map((c) => {
            // « jj/mm/aaaa hh », le titre commun aux constats d'une même heure.
            const tete = c.date ? ecrireInstant(new Date(c.date)).slice(0, 13) : "Sans date";
            const change = tete !== precedente;
            precedente = tete;
            const preuve = preuveDe(c);
            const gravite = c.type === "alerte" ? texte(c.donnees.gravite) : "";
            return (
              <li key={`${c.analyse_id}-${c.numero}`} className={gravite}>
                {change && <h3 className="heure-pleine">{c.date ? `${tete.replace(" ", ", ")} h` : tete}</h3>}
                <button
                  className="rang"
                  aria-current={c === lu || undefined}
                  onClick={() => {
                    setLu(c);
                    props.descendre();
                  }}
                >
                  <time className="mono">{instant(c.date).slice(-8)}</time>
                  <Vignette nature={preuve?.nature ?? ""} />
                  <span className="r-texte">
                    <strong>{gravite ? nommerRegle(texte(c.donnees.regle)) : decrire(c, true)}</strong>
                    <small className="mono">
                      {[preuve?.nom, texte(c.donnees.ordinateur)].filter(Boolean).join(", ")}
                    </small>
                  </span>
                  <span className="r-fin">{gravite ? <Gravite code={gravite} /> : <small>{nommerType(c.type)}</small>}</span>
                </button>
              </li>
            );
          })}
        </ol>
        {vue.total > vue.par_page && (
          <div className="bas-de-liste">
            <Pages {...vue} page={page} aller={(suite) => setPlace({ page: suite, debut, fin })} />
          </div>
        )}
      </div>
      {lu && (
        <div className="d-corps" key={`${lu.analyse_id}-${lu.numero}`}>
          <DetailConstat constat={lu} preuve={preuveDe(lu)?.nom ?? ""} fermer={() => setLu(undefined)} />
        </div>
      )}
    </div>
  );
}
