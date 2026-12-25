import { useContext, useEffect, useId, useState } from "react";
import { Attente, Erreur } from "./composants";
import { Cites, Citations, TEXTE_MAX } from "./Rapport";
import { appeler, type ConstatDate, type Phrase } from "./service";

interface Etat {
  installe: boolean;
  /** L'affaire a été ouverte comme essai : l'IA est réservée à ces affaires. */
  essai: boolean;
  autorise: boolean;
  modele: string;
  /** Par exemple Gemini, de Google. */
  fournisseur: string;
  editeur: string;
  /** En millionièmes de dollar, comme le plafond. */
  depense: number;
  plafond: number;
  constats_max: number;
}

interface Apercu {
  texte: string;
  sha256: string;
  modele: string;
  constats: { analyse_id: string; numero: number }[];
}

interface Resume {
  envoi_id: string;
  phrases: { texte: string; constats: ConstatDate[]; absentes: string[] }[];
  ecartees: number;
}

export type AjouterProposee = (texte: string, constats: ConstatDate[], envoi: string) => Promise<boolean>;

const dollars = (millioniemes: number) =>
  (millioniemes / 1_000_000).toLocaleString("fr-FR", { minimumFractionDigits: 2, maximumFractionDigits: 2 }) + " $";

/** Absent tant qu'aucune IA n'est installée, et hors des affaires d'essai. Rien ne part sans que la personne ait vu le texte. */
export function Assistant(props: {
  affaire: string;
  noms: Map<string, string>;
  phrases: Phrase[];
  version: unknown;
  ajouter?: AjouterProposee;
  decider?: (autorise: boolean) => void;
}) {
  const { affaire, version, decider } = props;
  const choix = useContext(Citations)?.constats ?? [];
  const [etat, setEtat] = useState<Etat>();
  const [apercu, setApercu] = useState<Apercu>();
  const [resume, setResume] = useState<Resume>();
  const [attente, setAttente] = useState(false);
  const [erreur, setErreur] = useState<string>();
  useEffect(() => {
    let actuel = true;
    appeler<Etat>("GET", `/assistant?affaire=${affaire}`).then(
      (e) => actuel && setEtat(e),
      (e: Error) => actuel && setErreur(e.message),
    );
    return () => {
      actuel = false;
    };
  }, [affaire, version, resume]);

  if (!etat?.installe || !etat.essai) return <Erreur message={erreur} />;
  const ia = etat.fournisseur;

  // Ceux que l'analyste vient de choisir, puis ceux que les faits du rapport citent déjà.
  const candidats = [...choix, ...props.phrases.filter((p) => p.nature === "fait").flatMap((p) => p.constats)];
  const uniques = [...new Map(candidats.map((c) => [`${c.analyse_id}/${c.numero}`, c])).values()];
  const constats = uniques.slice(0, etat.constats_max).map(({ analyse_id, numero }) => ({ analyse_id, numero }));

  const tenter = async (action: () => Promise<void>) => {
    setAttente(true);
    setErreur(undefined);
    try {
      await action();
    } catch (e) {
      setErreur((e as Error).message);
    } finally {
      setAttente(false);
    }
  };
  const preparer = () =>
    tenter(async () => {
      const vu = await appeler<Omit<Apercu, "constats">>("POST", "/assistant/apercu", {
        affaire_id: affaire,
        constats,
      });
      setApercu({ ...vu, constats });
    });
  const envoyer = (vu: Apercu) =>
    tenter(async () => {
      setApercu(undefined);
      setResume(
        await appeler<Resume>("POST", "/assistant/resume", {
          affaire_id: affaire,
          constats: vu.constats,
          sha256: vu.sha256,
        }),
      );
    });

  return (
    <section className="etape assistant" aria-label={`Résumé par ${ia}`}>
      <h2>Résumé par {ia}</h2>
      {!etat.autorise ? (
        <p>
          {ia} est une IA de {etat.editeur}, sur Internet. Rien ne lui est envoyé pour cette affaire tant que le
          responsable ne l'a pas autorisé.
        </p>
      ) : (
        <p>
          {ia} propose des phrases à partir des constats choisis et de ceux que les faits du rapport
          citent. Cette IA peut se tromper : relisez chaque phrase. Usage du mois : {dollars(etat.depense)} sur{" "}
          {dollars(etat.plafond)}, au prix payant. Une clé gratuite ne coûte rien.
        </p>
      )}
      <Erreur message={erreur} />
      {attente && <Attente />}
      {etat.autorise && props.ajouter && !attente && !apercu && (
        <>
          {constats.length === 0 && <p>Citez d'abord des constats, dans les résultats ou la chronologie.</p>}
          {uniques.length > constats.length && (
            <p>Seuls les {constats.length} premiers constats seront pris, sur {uniques.length}.</p>
          )}
          <div className="boutons">
            <button disabled={constats.length === 0} onClick={() => void preparer()}>
              Voir le texte à envoyer
            </button>
          </div>
        </>
      )}
      {apercu && (
        <>
          <h3>Texte qui partira chez {etat.editeur}</h3>
          <p>
            Données publiques ou fictives seulement. Le texte quitte le Sénégal, et {etat.editeur} peut le
            garder ; avec une clé gratuite, des personnes peuvent le lire et il sert à améliorer l'IA.
          </p>
          <pre className="envoi" tabIndex={0} aria-label="Texte à envoyer">
            {apercu.texte}
          </pre>
          <div className="boutons">
            <button onClick={() => void envoyer(apercu)}>Envoyer à {ia}</button>
            <button className="discret" onClick={() => setApercu(undefined)}>
              Ne pas envoyer
            </button>
          </div>
        </>
      )}
      {resume && props.ajouter && (
        <>
          <h3>Phrases proposées</h3>
          {resume.ecartees > 0 && (
            <p>
              {resume.ecartees} {resume.ecartees > 1 ? "phrases écartées" : "phrase écartée"}, faute de
              citer un constat envoyé.
            </p>
          )}
          <ul className="phrases">
            {resume.phrases.map((p, i) => (
              <Proposition
                key={`${resume.envoi_id}-${i}`}
                phrase={p}
                noms={props.noms}
                ajouter={(texte) => props.ajouter!(texte, p.constats, resume.envoi_id)}
              />
            ))}
          </ul>
        </>
      )}
      {decider && (
        <div className="boutons">
          <button className="discret" onClick={() => decider(!etat.autorise)}>
            {etat.autorise ? "Retirer l'autorisation" : `Autoriser ${ia}`}
          </button>
        </div>
      )}
    </section>
  );
}

function Proposition(props: {
  phrase: Resume["phrases"][number];
  noms: Map<string, string>;
  ajouter: (texte: string) => Promise<boolean>;
}) {
  const { phrase: p } = props;
  const [texte, setTexte] = useState(p.texte);
  const [envoi, setEnvoi] = useState(false);
  const [suite, setSuite] = useState<"ajoutee" | "ignoree">();
  const id = useId();
  if (suite === "ignoree") return null;
  if (suite) return <li>Ajoutée au rapport : {texte}</li>;
  return (
    <li>
      <div className="champ">
        <label htmlFor={id}>Phrase proposée</label>
        <textarea id={id} rows={3} maxLength={TEXTE_MAX} value={texte} onChange={(e) => setTexte(e.target.value)} />
      </div>
      {p.absentes.length > 0 && (
        <span className="signal">
          Absent des constats cités dans la proposition : {p.absentes.join(", ")}. Corrigez ou ignorez cette phrase.
        </span>
      )}
      <Cites constats={p.constats} noms={props.noms} />
      <div className="boutons">
        <button
          disabled={envoi || !texte.trim()}
          onClick={() => {
            setEnvoi(true);
            void props
              .ajouter(texte.trim())
              .then((fait) => fait && setSuite("ajoutee"))
              .finally(() => setEnvoi(false));
          }}
        >
          Ajouter cette phrase
        </button>
        <button className="discret" onClick={() => setSuite("ignoree")}>
          Ignorer
        </button>
      </div>
    </li>
  );
}
