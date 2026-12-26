import { Check, Circle, Download, ShieldCheck, TriangleAlert, X } from "lucide-react";
import { useEffect, useState } from "react";
import { instant, nommerOutil } from "./Analyses";
import { decrire } from "./Chronologie";
import { Attente, Empreinte, Erreur, Icone, Panneau } from "./composants";
import { formaterDate } from "./format";
import { natures, NouvellePhrase } from "./Rapport";
import { Trace } from "./Sceau";
import { type Affaire, appeler, type ConstatDate, type Nature, type Phrase, type RapportValide } from "./service";
import { compter } from "./taches";

interface Reponse {
  phrases: Phrase[];
  valides: RapportValide[];
}
const cleDe = (c: ConstatDate) => `${c.analyse_id} ${c.numero}`;

/** Étape 3 : le rapport tel qu'il sera lu, ses sources en marge. Le journal change `affaire` à chaque phrase. */
export function Feuille(props: {
  affaire: Affaire;
  /** Rend vrai si la phrase est inscrite. */
  ajouter?: (texte: string, nature: Nature) => Promise<boolean>;
  retirer?: (phrase: Phrase) => void;
  valider?: () => void;
  lireBrouillon: () => void;
  lireValide: (rapport: RapportValide) => void;
}) {
  const { affaire } = props;
  const [vue, setVue] = useState<Reponse>();
  const [erreur, setErreur] = useState<string>();
  const [visee, setVisee] = useState<string>();
  useEffect(() => {
    let actuel = true;
    appeler<Reponse>("GET", `/rapport?affaire=${affaire.id}`).then(
      (r) => actuel && (setVue(r), setErreur(undefined)),
      (e: Error) => actuel && setErreur(e.message),
    );
    return () => {
      actuel = false;
    };
  }, [affaire]);
  if (!vue) return erreur ? <Erreur message={erreur} /> : <Attente />;
  const { phrases, valides } = vue;
  const numeros = new Map<string, number>();
  const sources = phrases
    .flatMap((p) => p.constats)
    .filter((c) => !numeros.has(cleDe(c)) && numeros.set(cleDe(c), numeros.size + 1));
  const citees = affaire.preuves.filter((p) => sources.some((c) => c.preuve_id === p.id));
  const noms = new Map(affaire.preuves.map((p) => [p.id, p.nom]));
  const controles: [boolean, string][] = [
    [phrases.length > 0, "Au moins une phrase"],
    [phrases.length > 0 && phrases.every((p) => !p.change), "Les constats cités n'ont pas changé"],
    [phrases.length > 0 && phrases.every((p) => !p.absentes.length), "Chaque valeur écrite est dans un constat cité"],
  ];
  return (
    <section className="redaction" aria-label="Rapport de l'affaire">
      <div className="pile">
        <Erreur message={erreur} />
        {props.ajouter && <NouvellePhrase affaire={affaire.id} ajouter={props.ajouter} noms={noms} />}
        <article className="feuille">
          <header>
            <img src="/icone.svg" alt="" width="26" height="26" />
            <span>Rapport d'investigation numérique</span>
            <span className="mono">{affaire.reference}</span>
          </header>
          <h2>{affaire.intitule}</h2>
          <p className="chapeau">
            {compter(affaire.preuves.length, "preuve scellée", "preuves scellées")},{" "}
            {compter(sources.length, "constat cité", "constats cités")}. Heures en UTC.
          </p>
          {!phrases.length && <p className="blanc">Le rapport ne contient encore aucune phrase.</p>}
          {(Object.keys(natures) as Nature[]).map((nature) => {
            const siennes = phrases.filter((p) => p.nature === nature);
            return (
              siennes.length > 0 && (
                <section key={nature} aria-label={natures[nature].titre}>
                  <h3>{natures[nature].titre}</h3>
                  <ol className="phrases-feuille">
                    {siennes.map((p) => (
                      <li key={p.id}>
                        <p className="ph">
                          {p.texte}{" "}
                          {p.constats.map((c) => (
                            <button
                              key={cleDe(c)}
                              className="renvoi"
                              aria-label={`Source ${numeros.get(cleDe(c))}`}
                              aria-pressed={visee === cleDe(c)}
                              onClick={() => setVisee(cleDe(c))}
                            >
                              {numeros.get(cleDe(c))}
                            </button>
                          ))}
                        </p>
                        {p.change && (
                          <p className="reserve">
                            <Icone de={TriangleAlert} />
                            Un constat cité a changé depuis. Relisez cette phrase, puis retirez-la ou récrivez-la.
                          </p>
                        )}
                        {p.absentes.length > 0 && (
                          <p className="reserve">
                            <Icone de={TriangleAlert} />
                            Absent des constats cités : {p.absentes.join(", ")}. À vérifier.
                          </p>
                        )}
                        <small>
                          {p.acteur.split(" (")[0]}, le {formaterDate(p.date_utc)}
                        </small>
                        {props.retirer && (
                          <button className="nu retirer" onClick={() => props.retirer?.(p)}>
                            <Icone de={X} />
                            Retirer cette phrase
                          </button>
                        )}
                      </li>
                    ))}
                  </ol>
                </section>
              )
            );
          })}
          {citees.length > 0 && (
            <section>
              <h3>Preuves citées</h3>
              <ul className="annexe">
                {citees.map((p) => (
                  <li key={p.id}>
                    <Trace sha256={p.sha256} />
                    <span>
                      <strong className="mono">{p.nom}</strong>
                      <code>{p.sha256}</code>
                    </span>
                  </li>
                ))}
              </ul>
            </section>
          )}
        </article>
      </div>
      <div className="marge">
        <Panneau titre="Avant de valider">
          <ul className="controle">
            {controles.map(([fait, nom]) => (
              <li key={nom} className={fait ? "fait" : undefined}>
                <Icone de={fait ? Check : Circle} />
                {nom}
                <span className="cache">{fait ? " : oui" : " : pas encore"}</span>
              </li>
            ))}
          </ul>
          <p className="aide">
            Le fichier ajoute les liens confirmés, les limites et le chemin de chaque constat jusqu'à la preuve
            originale. Un responsable le valide : il est alors figé, numéroté, et son empreinte est inscrite au journal.
          </p>
          <div className="boutons">
            {phrases.length > 0 && props.valider && (
              <button onClick={props.valider}>
                <Icone de={ShieldCheck} />
                Valider le rapport
              </button>
            )}
            {phrases.length > 0 && (
              <button className="discret" onClick={props.lireBrouillon}>
                <Icone de={Download} />
                Télécharger le brouillon
              </button>
            )}
            {props.ajouter && (
              <a className="action discret" href={`#${affaire.id}/comprendre`}>
                Choisir des constats
              </a>
            )}
          </div>
        </Panneau>
        {valides.length > 0 && (
          <Panneau titre="Rapports validés">
            <ul className="valides">
              {valides.map((r) => (
                <li key={r.id}>
                  <div>
                    <strong>Rapport n° {r.numero}</strong>, le {formaterDate(r.valide_le)}
                    <Empreinte sha256={r.sha256} />
                  </div>
                  <button className="discret" onClick={() => props.lireValide(r)}>
                    Télécharger le rapport n° {r.numero}
                  </button>
                </li>
              ))}
            </ul>
          </Panneau>
        )}
        {sources.length > 0 && (
          <Panneau titre="Sources" nu>
            <ol className="sources" tabIndex={0}>
              {sources.map((c) => (
                <li key={cleDe(c)} className={visee === cleDe(c) ? "visee" : undefined}>
                  <b>{numeros.get(cleDe(c))}</b>
                  <div>
                    {decrire(c, true)}
                    <small>
                      <span className="mono preuve">{noms.get(c.preuve_id)}</span>, {nommerOutil(c.outil)}, constat{" "}
                      {c.numero}
                      {c.date && `, ${instant(c.date)}`}
                    </small>
                  </div>
                </li>
              ))}
            </ol>
          </Panneau>
        )}
      </div>
    </section>
  );
}
