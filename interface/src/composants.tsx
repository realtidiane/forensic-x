import {
  ArrowDown, ArrowUp, Check, CircleAlert, CircleSlash, Clock, Dot, type LucideIcon, OctagonAlert, TriangleAlert, X,
} from "lucide-react";
import {
  type CSSProperties,
  type InputHTMLAttributes,
  type ReactNode,
  useEffect,
  useId,
  useRef,
  useState,
  useSyncExternalStore,
} from "react";
import { formaterAttente } from "./format";
import { glisser } from "./mouvement";
import type { Analyse } from "./service";

export function valeurs(formulaire: HTMLFormElement): Record<string, string> {
  return Object.fromEntries(
    [...new FormData(formulaire)].filter((c): c is [string, string] => typeof c[1] === "string"),
  );
}

interface ProprietesChamp extends InputHTMLAttributes<HTMLInputElement> {
  nom: string;
  libelle: string;
  aide?: string;
}

export function Champ({ nom, libelle, aide, required = true, ...reste }: ProprietesChamp) {
  const id = useId();
  return (
    <div className="champ">
      <label htmlFor={id}>
        {libelle}
        {!required && <small> (facultatif)</small>}
      </label>
      <input
        id={id}
        name={nom}
        required={required}
        aria-describedby={aide && `${id}-aide`}
        {...reste}
      />
      {aide && <small id={`${id}-aide`}>{aide}</small>}
    </div>
  );
}

export function Erreur({ message }: { message?: string }) {
  return message ? (
    <p className="erreur" role="alert">
      {message}
    </p>
  ) : null;
}

/** Découpe l'empreinte en groupes de 8, pour la comparer à l'œil avec celle d'un procès-verbal. */
export function Empreinte({ sha256 }: { sha256: string }) {
  return (
    <code className="empreinte" aria-label={`SHA-256 ${sha256}`}>
      {sha256.match(/.{8}/g)?.map((groupe, i) => (
        <span key={i}>{groupe}</span>
      ))}
    </code>
  );
}

export interface DemandeMotif {
  question: string;
  consequence: string;
  /** Ce qui risque de faire échouer l'action, à lire avant de la confirmer. */
  alerte?: string;
  bouton: string;
  /** « Annuler » par défaut, à remplacer quand l'action est elle-même une annulation. */
  refus?: string;
  /** Champs propres à cette action, placés avant le motif. */
  champs?: ReactNode;
  /** Dit pourquoi la saisie ne convient pas, ou rien si elle convient. */
  verifier?: (saisie: Record<string, string>) => string | undefined;
  suite: (motif: string, saisie: Record<string, string>) => void;
}

/** Le temps que met une fenêtre à s'effacer, comme dans la feuille de style. */
const SORTIE = 180;

/** Une fenêtre qui se referme avant de disparaître. `cle` : ce qu'elle montre ; en changer la rouvre, même
 * pendant qu'elle se referme. */
export function useFenetre(fermer: () => void, cle?: unknown) {
  const boite = useRef<HTMLDialogElement>(null);
  const sortie = useRef(0);
  const finir = useRef(fermer);
  finir.current = fermer;
  const annuler = () => {
    clearTimeout(sortie.current);
    sortie.current = 0;
  };
  useEffect(() => {
    annuler();
    if (!boite.current?.open) boite.current?.showModal();
  }, [cle]);
  // Changer d'écran pendant la sortie la termine : sinon la fenêtre se rouvrirait, vide, sur le nouvel écran.
  useEffect(
    () => () => {
      if (!sortie.current) return;
      annuler();
      finir.current();
    },
    [],
  );
  const onClose = () => {
    if (boite.current?.open) return;
    annuler();
    sortie.current = window.setTimeout(() => {
      sortie.current = 0;
      finir.current();
    }, SORTIE);
  };
  return { boite, onClose };
}

/** Le motif est inscrit au journal : aucune de ces actions ne part sans lui. */
export function DialogueMotif({ demande, fermer }: { demande: DemandeMotif; fermer: () => void }) {
  const { boite, onClose } = useFenetre(fermer, demande);
  const [erreur, setErreur] = useState<string>();
  return (
    <dialog ref={boite} onClose={onClose} aria-labelledby="motif-question">
      <form
        onSubmit={(e) => {
          e.preventDefault();
          const saisie = valeurs(e.currentTarget);
          const motif = saisie.motif?.trim();
          if (!motif) return;
          const refus = demande.verifier?.(saisie);
          setErreur(refus);
          if (refus) return;
          boite.current?.close();
          demande.suite(motif, saisie);
        }}
      >
        <h2 id="motif-question">{demande.question}</h2>
        <p className="aide">{demande.consequence}</p>
        <Erreur message={demande.alerte} />
        {demande.champs}
        <Champ
          nom="motif"
          libelle="Motif"
          pattern=".*\S.*"
          maxLength={2000}
          autoFocus={!demande.champs}
        />
        <Erreur message={erreur} />
        <div className="boutons">
          <button>{demande.bouton}</button>
          <button type="button" className="discret" onClick={() => boite.current?.close()}>
            {demande.refus ?? "Annuler"}
          </button>
        </div>
      </form>
    </dialog>
  );
}

/** Une icône accompagne toujours un texte : elle est ignorée des lecteurs d'écran. */
export function Icone({ de: Dessin }: { de: LucideIcon }) {
  return <Dessin className="icone" aria-hidden="true" strokeWidth={1.75} />;
}

/** Un tableau ou un graphique dans son cadre. `nu` : le contenu va jusqu'au bord. */
export function Panneau(props: { titre: string; action?: ReactNode; nu?: boolean; children: ReactNode }) {
  return (
    <section className="panneau" aria-label={props.titre}>
      <header>
        <h2>{props.titre}</h2>
        {props.action}
      </header>
      {props.nu ? props.children : <div className="corps">{props.children}</div>}
    </section>
  );
}

/** Une partie d'écran sans cadre, séparée de la suivante par un trait. */
export function Volet(props: { titre: string; action?: ReactNode; children: ReactNode }) {
  return (
    <section className="volet" aria-label={props.titre}>
      <header>
        <h2>{props.titre}</h2>
        {props.action}
      </header>
      {props.children}
    </section>
  );
}

/** Le titre d'un écran, ce qu'il montre, et les actions qui le concernent. */
export function Titre(props: { nom: string; children?: ReactNode; actions?: ReactNode }) {
  return (
    <header className="titre">
      <div>
        <h1>{props.nom}</h1>
        {props.children && <p>{props.children}</p>}
      </div>
      {props.actions && <div className="boutons">{props.actions}</div>}
    </header>
  );
}

/** La place du contenu qui arrive. Ne paraît qu'après un instant : une réponse rapide ne clignote pas. */
export function Attente() {
  return (
    <div className="attente" role="status">
      <span className="cache">Chargement</span>
      <i />
      <i />
      <i />
      <i />
    </div>
  );
}

/** Un chiffre d'un tableau de bord, à placer dans un élément « tuiles ». `vers` : l'écran où agir. */
export function Tuile(props: {
  libelle: string;
  valeur: number | string;
  detail?: string;
  ton?: "incident" | "vif";
  vers?: string;
}) {
  const contenu = (
    <>
      <strong>{typeof props.valeur === "number" ? props.valeur.toLocaleString("fr") : props.valeur}</strong>
      <span>{props.libelle}</span>
      {props.detail && <small>{props.detail}</small>}
    </>
  );
  const classe = `tuile ${props.ton ?? ""}`;
  return props.vers ? (
    <a className={classe} href={props.vers}>
      {contenu}
    </a>
  ) : (
    <div className={classe}>{contenu}</div>
  );
}

export type Ton = "vif" | "succes" | "incident" | "attention" | "calme";

/** Un état : une icône et un mot. Sans icône, un point qui bat : quelque chose est en cours. */
export function Pastille({ ton, icone, children }: { ton: Ton; icone?: LucideIcon; children: ReactNode }) {
  return (
    <span className={`pastille ${ton}`}>
      {icone ? <Icone de={icone} /> : <span className="point" aria-hidden="true" />}
      <span>{children}</span>
    </span>
  );
}

const etats: Record<Analyse["etat"], [string, Ton, LucideIcon?]> = {
  en_attente: ["En attente", "calme", Clock],
  en_cours: ["En cours", "vif"],
  terminee: ["Terminée", "succes", Check],
  partielle: ["Incomplète", "attention", TriangleAlert],
  echouee: ["Échec", "incident", CircleAlert],
  annulee: ["Annulée", "calme", CircleSlash],
};
export const nommerEtat = (code: string) => (etats[code as Analyse["etat"]]?.[0] ?? code).toLowerCase();

export function EtatAnalyse({ analyse: a }: { analyse: Pick<Analyse, "etat" | "annulee_le" | "finie_le"> }) {
  if (a.annulee_le && !a.finie_le) return <Pastille ton="vif">Arrêt en cours</Pastille>;
  const [nom, ton, icone] = etats[a.etat];
  return (
    <Pastille ton={ton} icone={icone}>
      {nom}
    </Pastille>
  );
}

/** Les étapes que la plateforme connaît vraiment. Un moteur ne dit pas où il en est : l'écran non plus. */
export function Etapes({ etat }: { etat: Analyse["etat"] }) {
  const ici = etat === "en_attente" ? 0 : 1;
  return (
    <ol className={`etapes-analyse ${etat}`}>
      {["En attente", "En cours", "Résultats"].map((nom, i) => (
        <li key={nom} className={i < ici ? "faite" : i === ici ? "ici" : undefined} aria-current={i === ici ? "step" : undefined}>
          {nom}
        </li>
      ))}
    </ol>
  );
}

/** Au-delà, les lignes déborderaient de leur cadre pendant qu'elles changent de place. */
const LIGNES_MOBILES = 14;

/** Un tableau entier que la personne trie par colonne. Un tableau lu par pages n'y a pas droit : trier une
 * page ferait croire que toute la liste l'est. `cles` : ce qui classe chaque colonne. */
export function useTri<T extends { id: string }>(lignes: T[], cles: Record<string, (ligne: T) => string | number>) {
  const [tri, setTri] = useState<{ cle: string; sens: 1 | -1 }>();
  const lire = tri && cles[tri.cle];
  const triees = lire
    ? [...lignes].sort((a, b) => {
        const [x, y] = [lire(a), lire(b)];
        return tri.sens * (typeof x === "number" && typeof y === "number" ? x - y : String(x).localeCompare(String(y), "fr"));
      })
    : lignes;
  const colonne = (cle: string, nom: string, nombre?: boolean) => {
    const sens = tri?.cle === cle ? tri.sens : undefined;
    // Un nombre ou une date se cherche d'abord par le plus grand, un nom par la première lettre.
    const premier = nombre ? -1 : 1;
    return (
      <th
        scope="col"
        className={nombre ? "nombre" : undefined}
        aria-sort={sens ? (sens === 1 ? "ascending" : "descending") : "none"}
      >
        <button
          className="tri"
          onClick={() => glisser(() => setTri({ cle, sens: sens ? (-sens as 1 | -1) : premier }), "tri")}
        >
          {nom}
          <Icone de={sens === 1 ? ArrowUp : ArrowDown} />
        </button>
      </th>
    );
  };
  /** Garde la trace d'une ligne, pour qu'elle glisse vers sa nouvelle place. */
  const place = (id: string) => (lignes.length <= LIGNES_MOBILES ? ({ "--place": `ligne-${id}` } as CSSProperties) : undefined);
  return { triees, colonne, place };
}

/** Le temps écoulé depuis un instant, qui avance à l'écran. */
export function Depuis({ instant }: { instant: string }) {
  const [, battre] = useState(0);
  useEffect(() => {
    const minuterie = setInterval(() => battre((n) => n + 1), 1000);
    return () => clearInterval(minuterie);
  }, []);
  return <>{formaterAttente((Date.now() - Date.parse(instant)) / 1000)}</>;
}

const nomsGravites = [
  ["critical", "Critique", "critiques"],
  ["high", "Élevée", "élevées"],
  ["medium", "Moyenne", "moyennes"],
  ["low", "Faible", "faibles"],
] as const;
const signes: Record<string, LucideIcon> = { critical: OctagonAlert, high: TriangleAlert };

/** Une gravité : le signe, le mot et la couleur disent la même chose. */
export function Gravite({ code, alerte }: { code: string; alerte?: boolean }) {
  const nom = nomsGravites.find(([c]) => c === code)?.[1] ?? code;
  return (
    <span className={`gravite ${code}`}>
      <Icone de={signes[code] ?? Dot} />
      {alerte ? `Alerte ${nom.toLowerCase()}` : nom}
    </span>
  );
}
export type Gravites = Partial<Record<string, number>>;
export const compterGraves = (g: Gravites | null | undefined) => (g?.critical ?? 0) + (g?.high ?? 0);

/** La part de chaque gravité. `legende` écrit les nombres, sinon ils sont dits au survol. */
export function BarreGravites({ gravites, legende }: { gravites: Gravites; legende?: boolean }) {
  const vues = nomsGravites.filter(([code]) => gravites[code]);
  if (vues.length === 0) return null;
  const resume = vues.map(([code, , pluriel]) => `${gravites[code]?.toLocaleString("fr")} ${pluriel}`).join(", ");
  return (
    <>
      <div className="parts" role="img" aria-label={`Alertes : ${resume}`} title={resume}>
        {vues.map(([code]) => (
          <span key={code} className={code} style={{ flexGrow: gravites[code] }} />
        ))}
      </div>
      {legende && (
        <ul className="legende">
          {vues.map(([code, nom]) => (
            <li key={code}>
              <i className={code} />
              {nom} <strong>{gravites[code]?.toLocaleString("fr")}</strong>
            </li>
          ))}
        </ul>
      )}
    </>
  );
}

interface Annonce {
  id: number;
  ton: "succes" | "incident";
  texte: ReactNode;
}
let annonces: Annonce[] = [];
let suivante = 0;
const ecoutes = new Set<() => void>();
const publier = (suite: Annonce[]) => {
  annonces = suite;
  ecoutes.forEach((f) => f());
};
const retirerAnnonce = (id: number) => publier(annonces.filter((a) => a.id !== id));

/** Un message passager en bas de l'écran. Un incident reste jusqu'à ce qu'on le ferme. */
export function annoncer(ton: Annonce["ton"], texte: ReactNode) {
  const id = suivante++;
  publier([...annonces.slice(-3), { id, ton, texte }]);
  if (ton === "succes") setTimeout(() => retirerAnnonce(id), 12_000);
}

export function Annonces() {
  const vues = useSyncExternalStore(
    (f) => {
      ecoutes.add(f);
      return () => ecoutes.delete(f);
    },
    () => annonces,
  );
  return (
    <div className="annonces" aria-live="polite">
      {vues.map((a) => (
        <div key={a.id} className={`annonce ${a.ton}`}>
          <Icone de={a.ton === "succes" ? Check : CircleAlert} />
          <div>{a.texte}</div>
          <button className="nu" aria-label="Fermer ce message" onClick={() => retirerAnnonce(a.id)}>
            <Icone de={X} />
          </button>
        </div>
      ))}
    </div>
  );
}

/** La place d'un élément dans une suite : le style en tire le moment où il paraît. */
export const rang = (i: number) => ({ "--i": i }) as CSSProperties;
