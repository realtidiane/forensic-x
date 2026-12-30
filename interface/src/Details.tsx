import { Check, CircleHelp, ListChecks, Waypoints, X } from "lucide-react";
import { type ReactNode, useEffect, useState } from "react";
import { adresse, instant, nommerOutil, texte } from "./Analyses";
import { decrire } from "./Chronologie";
import { Attente, Erreur, Gravite, Icone } from "./composants";
import { formaterDate, insecables } from "./format";
import { lexique } from "./lexique";
import { appuis, contraires, genres } from "./Liens";
import { Citer } from "./Rapport";
import { Trace, Vignette } from "./Sceau";
import {
  type Affaire, type Analyse, appeler, type Constat, type ConstatDate, type Decision, type Lien, type Piste,
  type Preuve, type ResumeAlertes, type TypeConstat,
} from "./service";
import { compter } from "./taches";

/** Une règle qui a donné des alertes dans une analyse. Ses dates tiennent compte de l'horloge déclarée. */
export type Regle = ResumeAlertes["regles"][number] & { analyse: Analyse; preuve: Preuve };

export const corriger = (date: string | null, preuve: Preuve) =>
  date && preuve.avance_s ? new Date(Date.parse(date) - preuve.avance_s * 1000).toISOString() : date;

/** Ce que l'API rend pour une analyse, complété comme dans la chronologie de l'affaire. */
export const completer = (c: Constat, analyse: Analyse, preuve: Preuve, type: TypeConstat): ConstatDate => ({
  ...c, analyse_id: analyse.id, preuve_id: preuve.id, outil: analyse.outil, type,
  date: corriger(c.date, preuve), date_origine: c.date,
});

export const nommerRegle = (regle: string) => lexique[regle]?.titre ?? regle;

function Explique({ regle }: { regle: string }) {
  const mot = lexique[regle];
  return (
    <div className="explique">
      <h3>
        <Icone de={CircleHelp} />
        Signification
      </h3>
      {mot ? (
        <>
          <p>{mot.sens}</p>
          <p>
            <strong>Vérification conseillée.</strong> {mot.faire}
          </p>
        </>
      ) : (
        <p>
          Aucune explication simple n'existe encore pour cette règle : son nom technique est donné tel quel. Lisez le
          constat ci-dessous, puis demandez-vous si cette machine avait une raison normale de le faire.
        </p>
      )}
    </div>
  );
}

const PAR_PAGE = 200;

/** Une règle d'alerte : ce qu'elle veut dire, puis ses constats un par un. */
export function DetailRegle(props: { regle: Regle; affaire: string; autour: (date: string) => void }) {
  const { regle: r, affaire } = props;
  const { analyse, preuve } = r;
  const [rang, setRang] = useState(0);
  const [lus, setLus] = useState<{ page: number; constats: ConstatDate[] }>();
  const [erreur, setErreur] = useState<string>();
  const page = Math.floor(rang / PAR_PAGE);
  useEffect(() => {
    let actuel = true;
    const demande = new URLSearchParams({ type: "alerte", regle: r.regle, gravite: r.gravite, page: String(page) });
    appeler<{ constats: Constat[] }>("GET", `/analyses/${analyse.id}/constats?${demande}`).then(
      (x) =>
        actuel &&
        (setLus({ page, constats: x.constats.map((c) => completer(c, analyse, preuve, "alerte")) }), setErreur(undefined)),
      (e: Error) => actuel && setErreur(e.message),
    );
    return () => {
      actuel = false;
    };
  }, [analyse.id, r.regle, r.gravite, page]);
  const c = lus?.page === page ? lus.constats[rang % PAR_PAGE] : undefined;
  return (
    <article>
      <header className="d-tete">
        <Gravite code={r.gravite} />
        <h2>{nommerRegle(r.regle)}</h2>
        {lexique[r.regle] && <p className="mono aide">{r.regle}</p>}
      </header>
      <Explique regle={r.regle} />
      <dl className="d-chiffres">
        <Chiffre nom="Première fois">{instant(r.premiere) || "sans date"}</Chiffre>
        <Chiffre nom="Dernière fois">{instant(r.derniere) || "sans date"}</Chiffre>
        <Chiffre nom={r.nombre > 1 ? "Constats" : "Constat"}>{r.nombre.toLocaleString("fr")}</Chiffre>
        <Chiffre nom={r.machines > 1 ? "Machines" : "Machine"}>{r.machines.toLocaleString("fr")}</Chiffre>
      </dl>
      <Erreur message={erreur} />
      {!c && !erreur && <Attente />}
      {c && (
        <section className="constat">
          <h3>
            Constat {c.numero}
            {r.nombre > 1 && (
              <span className="pas-a-pas">
                <button className="discret" disabled={rang === 0} onClick={() => setRang(rang - 1)}>
                  Précédent
                </button>
                <span role="status">
                  {(rang + 1).toLocaleString("fr")} sur {r.nombre.toLocaleString("fr")}
                </span>
                <button className="discret" disabled={rang + 1 >= r.nombre} onClick={() => setRang(rang + 1)}>
                  Suivant
                </button>
              </span>
            )}
          </h3>
          <Brut constat={c} />
          <Provenance preuve={preuve} constat={c} />
        </section>
      )}
      <footer className="d-actions">
        {c && <Citer constat={c} grand />}
        {c?.date && (
          <button className="discret" onClick={() => props.autour(c.date ?? "")}>
            Voir ce qui l'entoure
          </button>
        )}
        <a className="action discret" href={`#${affaire}/comprendre/preuve/${preuve.id}`}>
          Ouvrir la preuve
        </a>
      </footer>
    </article>
  );
}

const Chiffre = ({ nom, children }: { nom: string; children: ReactNode }) => (
  <div>
    <dt>{nom}</dt>
    <dd>{children}</dd>
  </div>
);

/** Ce que le moteur a relevé, mot pour mot, une valeur par ligne. */
function Brut({ constat: c }: { constat: ConstatDate }) {
  const d = c.donnees;
  const lignes: [string, string][] = [
    ["Date (UTC)", instant(c.date) + (c.date !== c.date_origine ? ` (à l'horloge de la machine : ${instant(c.date_origine)})` : "")],
    ["Machine", texte(d.ordinateur)],
    ["Journal", [texte(d.canal), d.evenement && `événement ${texte(d.evenement)}`].filter(Boolean).join(", ")],
    ["De", adresse(d.origine, d.port_origine)],
    ["Vers", adresse(d.destination, d.port_destination)],
    ["Protocole", texte(d.protocole)],
    ["Catégorie", texte(d.categorie)],
    ...texte(d.details).split("\n").map((l): [string, string] => {
      const [, cle = "", valeur = l] = /^([^:\\/()]{2,24}) : (.*)$/.exec(l) ?? [];
      return [cle, valeur];
    }),
  ];
  return (
    <dl className="brut mono">
      {lignes.map(([nom, valeur], i) =>
        valeur ? (
          <div key={i}>
            <dt>{nom}</dt>
            <dd>{valeur}</dd>
          </div>
        ) : null,
      )}
    </dl>
  );
}

/** Le chemin d'un constat jusqu'à l'original scellé. */
function Provenance({ preuve, constat: c }: { preuve: Preuve; constat: ConstatDate }) {
  const [source] = c.sources;
  return (
    <ol className="provenance" aria-label="D'où vient ce constat">
      <li>
        <Vignette nature={preuve.nature} />
        <span>
          <strong className="mono">{preuve.nom}</strong>
          <Trace sha256={preuve.sha256} />
        </span>
      </li>
      <li>
        <span>
          <small>Lu par</small>
          <strong>{nommerOutil(c.outil)}</strong>
        </span>
      </li>
      {source && (
        <li>
          <span title={source.fichier}>
            <small>Sortie brute</small>
            <strong className="mono">ligne {source.ligne}</strong>
          </span>
        </li>
      )}
    </ol>
  );
}

function Constats({ constats, preuves }: { constats: ConstatDate[]; preuves: Preuve[] }) {
  return (
    <ul className="petits-constats">
      {constats.map((c) => (
        <li key={`${c.analyse_id}-${c.numero}`}>
          <time className="mono">{instant(c.date) || "Sans date"}</time>
          <div>
            {decrire(c, true)}
            <small>
              <span className="mono preuve">{preuves.find((p) => p.id === c.preuve_id)?.nom}</span>,{" "}
              {nommerOutil(c.outil)}, constat {c.numero}
            </small>
          </div>
          <Citer constat={c} />
        </li>
      ))}
    </ul>
  );
}

export function DetailPiste({ piste, affaire }: { piste: Piste; affaire: Affaire }) {
  return (
    <article>
      <header className="d-tete">
        <span className="genre-rang">
          <Icone de={ListChecks} />
          Piste
        </span>
        <h2>{insecables(piste.verifier)}</h2>
      </header>
      <div className="explique">
        <h3>
          <Icone de={CircleHelp} />
          Pourquoi cette piste
        </h3>
        <p>{insecables(piste.raison)}</p>
        <p>
          C'est une question à vérifier, pas une conclusion. Elle n'entre pas dans le rapport ; les constats que vous
          citez, si.
        </p>
      </div>
      <Constats constats={piste.constats} preuves={affaire.preuves} />
    </article>
  );
}

const CONSTATS_VUS = 6;

/** Un élément commun à plusieurs preuves : ce qui l'appuie, ce qui le fragilise, et l'avis à donner. */
export function DetailLien(props: {
  lien: Lien;
  affaire: Affaire;
  donner?: (lien: Lien, decision: Decision) => void;
}) {
  const { lien, affaire, donner } = props;
  const { genre, valeur, sha256, avis } = lien;
  const [constats, setConstats] = useState<ConstatDate[]>();
  const [erreur, setErreur] = useState<string>();
  const [tous, setTous] = useState(false);
  useEffect(() => {
    let actuel = true;
    appeler<ConstatDate[]>("GET", `/liens/constats?${new URLSearchParams({ affaire: affaire.id, genre, valeur })}`).then(
      (r) => actuel && setConstats(r),
      (e: Error) => actuel && setErreur(e.message),
    );
    return () => {
      actuel = false;
    };
  }, [affaire.id, genre, valeur, sha256]);
  const total = lien.sources.reduce((n, s) => n + s.nombre, 0);
  const noms = new Set(lien.sources.map((s) => affaire.preuves.find((p) => p.id === s.preuve_id)?.nom));
  return (
    <article>
      <header className="d-tete">
        <span className="genre-rang">
          <Icone de={Waypoints} />
          {genres[genre].nom}
        </span>
        <h2 className="mono valeur-lien">{lien.noms.join(", ") || valeur}</h2>
        {lien.noms.length > 0 && <p className="aide mono valeur-lien">{valeur}</p>}
        <p className="aide">
          {genres[genre].regle} {`Ici\u00a0: ${[...noms].join(", ")}.`}
        </p>
      </header>
      {avis && (
        <p className={avis.decision === "confirme" ? "succes" : "avis-rejete"}>
          <strong>{avis.decision === "confirme" ? "Lien confirmé" : "Lien rejeté"}</strong> par{" "}
          {avis.acteur.split(" (")[0]}, le {formaterDate(avis.date_utc)} : {avis.motif}
          {avis.change && <span className="signal">Le lien a changé depuis cet avis. À relire.</span>}
        </p>
      )}
      <div className="pour-contre">
        <section>
          <h3>Ce qui l'appuie</h3>
          <ul>
            {lien.appuis.map((a) => (
              <li key={a}>
                <Icone de={Check} />
                {appuis[a] ?? a}
              </li>
            ))}
            {!lien.appuis.length && <li>Rien d'autre que l'élément commun</li>}
          </ul>
        </section>
        <section>
          <h3>Ce qui le fragilise</h3>
          <ul>
            {lien.contraires.map((c) => (
              <li key={c.code}>
                <Icone de={X} />
                {contraires[c.code]?.(c.jours ?? 0) ?? c.code}
              </li>
            ))}
            {!lien.contraires.length && <li>Rien de relevé</li>}
          </ul>
        </section>
      </div>
      <Erreur message={erreur} />
      {constats && (
        <div>
          <Constats constats={tous ? constats : constats.slice(0, CONSTATS_VUS)} preuves={affaire.preuves} />
          {constats.length > CONSTATS_VUS && !tous && (
            <button className="nu" onClick={() => setTous(true)}>
              Voir les {constats.length} constats
            </button>
          )}
          {total > constats.length && (tous || constats.length <= CONSTATS_VUS) && (
            <p className="aide">
              {compter(constats.length, "constat")} sur {total.toLocaleString("fr")} : au plus 50 par outil, ceux qui
              appuient le lien d'abord.
            </p>
          )}
        </div>
      )}
      {donner && (
        <footer className="d-actions">
          {(avis?.decision !== "confirme" || avis.change) && (
            <button onClick={() => donner(lien, "confirme")}>
              <Icone de={Check} />
              Confirmer le lien
            </button>
          )}
          {(avis?.decision !== "rejete" || avis.change) && (
            <button className="discret" onClick={() => donner(lien, "rejete")}>
              <Icone de={X} />
              Rejeter le lien
            </button>
          )}
        </footer>
      )}
    </article>
  );
}
