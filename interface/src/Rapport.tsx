import { Check, Quote } from "lucide-react";
import { createContext, type ReactNode, useContext, useId, useState } from "react";
import { instant, nommerOutil } from "./Analyses";
import { decrire } from "./Chronologie";
import { Erreur, Icone, valeurs } from "./composants";
import { appeler, type ConstatDate, type Nature } from "./service";

/** Le serveur refuse au-delà. */
const CITATIONS_MAX = 20;
const TEXTE_MAX = 2000;

/** Les constats choisis dans tous les onglets pour la prochaine phrase. */
interface Choix {
  constats: ConstatDate[];
  changer: (constats: ConstatDate[]) => void;
}
export const Citations = createContext<Choix | undefined>(undefined);

const meme = (a: ConstatDate, b: ConstatDate) => a.analyse_id === b.analyse_id && a.numero === b.numero;

/** Absent pour qui ne peut pas écrire dans le rapport. */
export function Citer({ constat, grand }: { constat: ConstatDate; /** Le geste principal du détail. */ grand?: boolean }) {
  const choix = useContext(Citations);
  if (!choix) return null;
  const choisi = choix.constats.some((c) => meme(c, constat));
  return (
    <button
      className={!grand ? "citer" : choisi ? "discret" : undefined}
      aria-pressed={choisi}
      aria-label={grand ? undefined : `Citer le constat ${constat.numero}`}
      disabled={!choisi && choix.constats.length >= CITATIONS_MAX}
      onClick={() =>
        choix.changer(
          choisi ? choix.constats.filter((c) => !meme(c, constat)) : [...choix.constats, constat],
        )
      }
    >
      {grand && <Icone de={choisi ? Check : Quote} />}
      {choisi ? "Cité" : "Citer"}
      {grand && " dans le rapport"}
    </button>
  );
}

export const natures: Record<Nature, { titre: string; choix: string }> = {
  fait: { titre: "Faits constatés", choix: "Un fait que les constats montrent" },
  interpretation: { titre: "Interprétation de l'analyste", choix: "Une interprétation" },
};

export function NouvellePhrase(props: {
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

function Cites(props: {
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
