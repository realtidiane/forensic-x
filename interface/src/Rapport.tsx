import { createContext, type ReactNode, useContext, useEffect, useId, useState } from "react";
import { instant, nommerOutil } from "./Analyses";
import { type AjouterProposee, Assistant } from "./Assistant";
import { decrire } from "./Chronologie";
import { Attente, Empreinte, Erreur, Titre, valeurs } from "./composants";
import { formaterDate } from "./format";
import { appeler, type ConstatDate, type Nature, type Phrase, type Preuve, type RapportValide } from "./service";

/** Le serveur refuse au-delà. */
const CITATIONS_MAX = 20;
export const TEXTE_MAX = 2000;

/** Les constats choisis dans tous les onglets pour la prochaine phrase. */
interface Choix {
  constats: ConstatDate[];
  changer: (constats: ConstatDate[]) => void;
}
export const Citations = createContext<Choix | undefined>(undefined);

const meme = (a: ConstatDate, b: ConstatDate) => a.analyse_id === b.analyse_id && a.numero === b.numero;

/** Absent pour qui ne peut pas écrire dans le rapport. */
export function Citer({ constat }: { constat: ConstatDate }) {
  const choix = useContext(Citations);
  if (!choix) return null;
  const choisi = choix.constats.some((c) => meme(c, constat));
  return (
    <button
      className="citer"
      aria-pressed={choisi}
      aria-label={`Citer le constat ${constat.numero}`}
      disabled={!choisi && choix.constats.length >= CITATIONS_MAX}
      onClick={() =>
        choix.changer(
          choisi ? choix.constats.filter((c) => !meme(c, constat)) : [...choix.constats, constat],
        )
      }
    >
      {choisi ? "Cité" : "Citer"}
    </button>
  );
}

const natures: Record<Nature, { titre: string; choix: string }> = {
  fait: { titre: "Faits constatés", choix: "Un fait que les constats montrent" },
  interpretation: { titre: "Interprétation de l'analyste", choix: "Une interprétation" },
};

interface Reponse {
  phrases: Phrase[];
  valides: RapportValide[];
}

/** Le journal change `version` à chaque phrase. */
export function Rapport(props: {
  affaire: string;
  preuves: Preuve[];
  version: unknown;
  /** Rend vrai si la phrase est inscrite. */
  ajouter?: (texte: string, nature: Nature) => Promise<boolean>;
  /** Une phrase partie d'une proposition de l'IA, avec les constats qu'elle cite. */
  ajouterProposee?: AjouterProposee;
  /** Autorise ou retire l'IA pour l'affaire. */
  deciderAssistant?: (autorise: boolean) => void;
  retirer?: (phrase: Phrase) => void;
  valider?: () => void;
  lireBrouillon: () => void;
  lireValide: (rapport: RapportValide) => void;
}) {
  const { affaire, version } = props;
  const [vue, setVue] = useState<Reponse>();
  const [erreur, setErreur] = useState<string>();
  const noms = new Map(props.preuves.map((p) => [p.id, p.nom]));
  useEffect(() => {
    let actuel = true;
    appeler<Reponse>("GET", `/rapport?affaire=${affaire}`).then(
      (r) => actuel && (setVue(r), setErreur(undefined)),
      (e: Error) => actuel && setErreur(e.message),
    );
    return () => {
      actuel = false;
    };
  }, [affaire, version]);

  return (
    <section aria-label="Rapport de l'affaire">
      <Titre nom="Rapport">
        Chaque phrase cite les constats qui la prouvent. Le rapport y ajoute les liens confirmés, les
        limites, et le chemin de chaque constat jusqu'à la preuve originale.
      </Titre>
      <Erreur message={erreur} />
      {!vue && !erreur && <Attente />}
      {props.ajouter && <NouvellePhrase affaire={affaire} ajouter={props.ajouter} noms={noms} />}
      {vue && (
        <Assistant
          affaire={affaire}
          noms={noms}
          phrases={vue.phrases}
          version={version}
          ajouter={props.ajouterProposee}
          decider={props.deciderAssistant}
        />
      )}
      {vue && vue.phrases.length === 0 && (
        <p className="vide">Le rapport ne contient encore aucune phrase.</p>
      )}
      {vue &&
        (Object.keys(natures) as Nature[]).map((nature) => {
          const phrases = vue.phrases.filter((p) => p.nature === nature);
          return (
            phrases.length > 0 && (
              <section key={nature} aria-label={natures[nature].titre}>
                <h2 className="sous-titre">{natures[nature].titre}</h2>
                <ol className="phrases">
                  {phrases.map((p) => (
                    <FichePhrase key={p.id} phrase={p} noms={noms} retirer={props.retirer} />
                  ))}
                </ol>
              </section>
            )
          );
        })}
      {vue && vue.phrases.length > 0 && (
        <div className="boutons">
          {props.valider && <button onClick={props.valider}>Valider le rapport</button>}
          <button className="discret" onClick={props.lireBrouillon}>
            Télécharger le brouillon
          </button>
        </div>
      )}
      {vue && vue.valides.length > 0 && (
        <section aria-label="Rapports validés">
          <h2 className="sous-titre">Rapports validés</h2>
          <ul className="valides">
            {vue.valides.map((r) => (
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
        </section>
      )}
    </section>
  );
}

function NouvellePhrase(props: {
  affaire: string;
  ajouter: (texte: string, nature: Nature) => Promise<boolean>;
  noms: Map<string, string>;
}) {
  const choix = useContext(Citations);
  const [envoi, setEnvoi] = useState(false);
  const [texte, setTexte] = useState("");
  const [erreur, setErreur] = useState<string>();
  const id = useId();
  if (!choix || choix.constats.length === 0)
    return (
      <p className="etape">
        Pour écrire une phrase, choisissez d'abord ses constats : bouton « Citer » dans les résultats,
        les liens et la chronologie.
      </p>
    );
  const partir = async () => {
    try {
      const constats = choix.constats.map(({ analyse_id, numero }) => ({ analyse_id, numero }));
      const propose = await appeler<{ texte: string }>("POST", "/rapport/proposition", {
        affaire_id: props.affaire,
        constats,
      });
      // Ce qui est déjà écrit n'est jamais remplacé.
      setTexte((deja) => [deja.trim(), propose.texte].filter(Boolean).join(" ").slice(0, TEXTE_MAX));
      setErreur(undefined);
    } catch (e) {
      setErreur((e as Error).message);
    }
  };
  return (
    <form
      className="etape"
      aria-label="Nouvelle phrase"
      onSubmit={(e) => {
        e.preventDefault();
        const { nature } = valeurs(e.currentTarget);
        if (!texte.trim()) return;
        setEnvoi(true);
        void props
          .ajouter(texte.trim(), nature as Nature)
          .then((fait) => fait && setTexte(""))
          .finally(() => setEnvoi(false));
      }}
    >
      <h2>Nouvelle phrase</h2>
      <Cites constats={choix.constats} noms={props.noms}>
        {(c) => <Citer constat={c} />}
      </Cites>
      <div className="champ">
        <label htmlFor={id}>Phrase</label>
        <textarea
          id={id}
          required
          maxLength={TEXTE_MAX}
          rows={5}
          value={texte}
          aria-describedby={`${id}-aide`}
          onChange={(e) => setTexte(e.target.value)}
        />
        <small id={`${id}-aide`}>
          Vous pouvez partir du texte des constats : la plateforme les met en phrases, sans IA et sans
          rien en déduire. Relisez, raccourcissez, corrigez.
        </small>
        <div className="boutons">
          <button type="button" className="discret" onClick={() => void partir()}>
            Partir du texte des constats
          </button>
        </div>
        <Erreur message={erreur} />
      </div>
      <fieldset className="choix">
        <legend>Cette phrase est</legend>
        {(Object.keys(natures) as Nature[]).map((nature) => (
          <label key={nature}>
            <input type="radio" name="nature" value={nature} defaultChecked={nature === "fait"} />{" "}
            {natures[nature].choix}
          </label>
        ))}
      </fieldset>
      <div className="boutons">
        <button disabled={envoi}>Ajouter au rapport</button>
        <button type="button" className="discret" onClick={() => choix.changer([])}>
          Abandonner ce choix
        </button>
      </div>
    </form>
  );
}

function FichePhrase(props: {
  phrase: Phrase;
  noms: Map<string, string>;
  retirer?: (phrase: Phrase) => void;
}) {
  const { phrase: p, retirer } = props;
  const [ouvert, setOuvert] = useState(false);
  return (
    <li>
      <p className="phrase">{p.texte}</p>
      <small>
        {p.acteur.split(" (")[0]}, le {formaterDate(p.date_utc)}
        {p.proposee_par_ia && ". À partir d'une proposition de l'IA, relue"}
      </small>
      {p.change && (
        <span className="signal">
          Un constat cité a disparu ou changé. Retirez cette phrase pour pouvoir valider.
        </span>
      )}
      {p.absentes.length > 0 && (
        <span className="signal">
          Absent des constats cités : {p.absentes.join(", ")}. Vérifiez, ou citez le constat qui le
          montre.
        </span>
      )}
      {ouvert && <Cites constats={p.constats} noms={props.noms} />}
      <div className="boutons">
        <button className="discret" aria-expanded={ouvert} onClick={() => setOuvert(!ouvert)}>
          {ouvert ? "Masquer les preuves" : `Voir les preuves (${p.constats.length})`}
        </button>
        {retirer && (
          <button className="discret" onClick={() => retirer(p)}>
            Retirer du rapport
          </button>
        )}
      </div>
    </li>
  );
}

export function Cites(props: {
  constats: ConstatDate[];
  noms: Map<string, string>;
  children?: (constat: ConstatDate) => ReactNode;
}) {
  return (
    <ul className="cites">
      {props.constats.map((c) => (
        <li key={`${c.analyse_id}-${c.numero}`}>
          <div>
            {decrire(c)}
            <small>
              {[
                instant(c.date),
                props.noms.get(c.preuve_id),
                `${nommerOutil(c.outil)}, constat ${c.numero}`,
              ]
                .filter(Boolean)
                .join(". ")}
            </small>
          </div>
          {props.children?.(c)}
        </li>
      ))}
    </ul>
  );
}
