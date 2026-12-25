import { useEffect, useState } from "react";
import { nommerVersion } from "./Analyses";
import { Attente, Empreinte, Erreur, nommerEtat, Titre } from "./composants";
import { formaterAvance, formaterDate, nommerAction, simplifier } from "./format";
import { type Affaire, appeler, type Entree } from "./service";

const PAR_PAGE = 100;
/** Ce que chaque filtre garde : le début du nom des actions. */
const genres: Record<string, string[]> = {
  Preuves: ["preuve_", "horloge_", "copie_"],
  Analyses: ["analyse_", "annulation_"],
  "Liens et rapport": ["lien_", "phrase_", "rapport_"],
  "Affaire et accès": ["affaire_", "membre_"],
  IA: ["assistant_"],
  Incidents: ["incident_"],
};

/** Ce que l'entrée concerne : une personne, une preuve, ou un fichier refusé. */
function objet(e: Entree, preuves: Map<string, string>): string | undefined {
  if (e.preuve_id) return preuves.get(e.preuve_id);
  if (e.action.startsWith("lien_")) return String(e.details.valeur);
  if (e.action.startsWith("membre_")) return `${e.details.nom} (${e.details.identifiant})`;
  if (e.action === "incident_empreinte") return String(e.details.nom);
}

/** Tout ce qui a été fait dans l'affaire. Rien ne s'y efface. */
export function Journal({ affaire }: { affaire: Affaire }) {
  const [entrees, setEntrees] = useState<Entree[]>();
  const [erreur, setErreur] = useState<string>();
  const [genre, setGenre] = useState("");
  const [recherche, setRecherche] = useState("");
  const [nombre, setNombre] = useState(PAR_PAGE);
  const filtrer = (changer: () => void) => {
    changer();
    setNombre(PAR_PAGE);
  };
  useEffect(() => {
    appeler<Entree[]>("GET", `/affaires/${affaire.id}/historique`)
      .then(setEntrees)
      .catch((e: Error) => setErreur(e.message));
  }, [affaire]);

  const noms = new Map(affaire.preuves.map((p) => [p.id, p.nom]));
  const cherche = simplifier(recherche);
  const vues = [...(entrees ?? [])]
    .reverse()
    .filter(
      (e) =>
        (!genre || genres[genre]?.some((debut) => e.action.startsWith(debut))) &&
        (!cherche ||
          simplifier(
            [nommerAction(e.action), objet(e, noms), e.motif, e.acteur, e.details.sha256].join(" "),
          ).includes(cherche)),
    );
  return (
    <>
      <Titre nom="Journal">
        Tout ce qui a été fait dans l'affaire, du plus récent au plus ancien. Chaque entrée porte
        l'empreinte de la précédente : en ôter ou en changer une se verrait au contrôle.
      </Titre>
      <Erreur message={erreur} />
      {!entrees && !erreur && <Attente />}
      {entrees && (
        <div className="filtres">
          <label>
            Gestes{" "}
            <select value={genre} onChange={(e) => filtrer(() => setGenre(e.target.value))}>
              <option value="">Tous</option>
              {Object.keys(genres).map((g) => (
                <option key={g}>{g}</option>
              ))}
            </select>
          </label>
          <label>
            Chercher{" "}
            <input
              type="search"
              value={recherche}
              onChange={(e) => filtrer(() => setRecherche(e.target.value))}
            />
          </label>
          <span className="aide fin" role="status">
            {vues.length === entrees.length
              ? `${entrees.length.toLocaleString("fr")} ${entrees.length > 1 ? "entrées" : "entrée"}`
              : `${vues.length.toLocaleString("fr")} sur ${entrees.length.toLocaleString("fr")} entrées`}
          </span>
        </div>
      )}
      {entrees && vues.length === 0 && <p className="vide">Aucune entrée avec ces filtres.</p>}
      <ol className="chaine">
        {vues.slice(0, nombre).map((e) => (
          <li key={e.sequence} className={e.action.startsWith("incident") ? "incident" : undefined}>
            <time dateTime={e.date_utc}>{formaterDate(e.date_utc)}</time>
            <div>
              <strong>{nommerAction(e.action)}</strong>
              {objet(e, noms) && <span> : {objet(e, noms)}</span>}
              <p>{e.motif}</p>
              {e.action === "analyse_finie" && (
                <p>
                  {nommerVersion(String(e.details.outil), e.details.version)}, état :{" "}
                  {nommerEtat(String(e.details.etat))}
                </p>
              )}
              {e.action === "horloge_declaree" && (
                <p>
                  Horloge {formaterAvance(Number(e.details.avance_s))}, auparavant{" "}
                  {formaterAvance(Number(e.details.avance_precedente_s))}
                </p>
              )}
              {e.action === "analyse_demandee" && !!e.details.objet && (
                <p>Fichier demandé : {String(e.details.objet)}</p>
              )}
              {e.action === "preuve_deposee" && !!e.details.origine_id && (
                <p>Extraite de {noms.get(String(e.details.origine_id))}</p>
              )}
              {["affaire_exportee", "rapport_valide", "assistant_envoi"].includes(e.action) && (
                <Empreinte sha256={String(e.details.sha256)} />
              )}
              {e.action === "analyse_finie" && !!e.details.sha256_manifeste && (
                <Empreinte sha256={String(e.details.sha256_manifeste)} />
              )}
              {e.action === "incident_empreinte" && (
                <dl className="ecart">
                  <dt>Fournie</dt>
                  <dd><Empreinte sha256={String(e.details.sha256_attendu)} /></dd>
                  <dt>Calculée</dt>
                  <dd><Empreinte sha256={String(e.details.sha256_calcule)} /></dd>
                </dl>
              )}
              <small title={e.acteur}>{e.acteur.split(" (")[0]}</small>
            </div>
            <code title={`Empreinte de l'entrée ${e.sequence} : ${e.empreinte}`}>
              {e.empreinte.slice(0, 8)}
            </code>
          </li>
        ))}
      </ol>
      {vues.length > nombre && (
        <button className="discret" onClick={() => setNombre(nombre + PAR_PAGE)}>
          Voir les entrées plus anciennes
        </button>
      )}
    </>
  );
}
