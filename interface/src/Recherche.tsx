import { X } from "lucide-react";
import { type FormEvent, useEffect, useState } from "react";
import { nommerType, Pages, typesDeConstat } from "./Analyses";
import { TableauConstats } from "./Chronologie";
import { Attente, Erreur, Icone, Titre } from "./composants";
import { ecrireInstant, lireInstant } from "./format";
import { appeler, type ConstatDate, type Preuve, type TypeConstat } from "./service";

interface Proposition {
  types: TypeConstat[];
  recherche: string;
  /** En UTC, sans fuseau écrit. Le début est compris, la fin exclue. */
  debut: string | null;
  fin: string | null;
  assistant: "utilise" | "absent" | "analyse" | "occupe" | "muet";
}

interface Reponse {
  total: number;
  par_page: number;
  constats: ConstatDate[];
}

const aRelire = "Les dates et le texte viennent de la question. Choisissez vous-même les résultats à montrer.";
const explications: Record<Proposition["assistant"], string> = {
  utilise: "Recherche préparée par l'assistant, qui n'a lu que votre question. Relisez-la : il peut se tromper de résultats.",
  absent: aRelire,
  analyse: `Une analyse est en cours : l'assistant lui laisse la mémoire de la machine. ${aRelire}`,
  occupe: `L'assistant répond déjà à quelqu'un. ${aRelire}`,
  muet: `L'assistant n'a pas su répondre. ${aRelire}`,
};
const vides = { types: [] as TypeConstat[], recherche: "", debut: "", fin: "" };
/** Une fin exclue s'affiche comme la dernière minute comprise. */
const ecrireBorne = (valeur: string | null, retrait = 0) =>
  valeur ? ecrireInstant(new Date(Date.parse(`${valeur}Z`) - retrait * 60_000)).slice(0, 16) : "";

/** Tous les constats de l'affaire, datés ou non. Une question remplit les filtres, l'analyste les relit. */
export function Recherche({ affaire, preuves }: { affaire: string; preuves: Preuve[] }) {
  const [filtres, setFiltres] = useState(vides);
  const [page, setPage] = useState(0);
  const [vue, setVue] = useState<Reponse>();
  const [erreur, setErreur] = useState<string>();
  const [enCours, setEnCours] = useState(false);
  const [avis, setAvis] = useState<string>();
  const debut = lireInstant(filtres.debut);
  const fin = lireInstant(filtres.fin, true);
  const fausses = (["debut", "fin"] as const).filter((c) => filtres[c].trim() && !{ debut, fin }[c]);
  const inversees = !!debut && !!fin && debut >= fin;
  const invalide = fausses.length > 0 || inversees;
  const actifs = filtres.types.length > 0 || !!filtres.recherche.trim() || !!filtres.debut || !!filtres.fin;
  const types = filtres.types.join();

  const changer = (nouveaux: Partial<typeof vides>) => {
    setFiltres((anciens) => ({ ...anciens, ...nouveaux }));
    setPage(0);
  };

  async function preparer(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    const question = String(new FormData(e.currentTarget).get("question")).trim();
    setEnCours(true);
    setAvis(undefined);
    setErreur(undefined);
    try {
      const p = await appeler<Proposition>("POST", "/question", { affaire_id: affaire, question });
      changer({
        types: p.types,
        recherche: p.recherche,
        debut: ecrireBorne(p.debut),
        fin: ecrireBorne(p.fin, 1),
      });
      setAvis(explications[p.assistant]);
    } catch (probleme) {
      setErreur((probleme as Error).message);
    }
    setEnCours(false);
  }

  useEffect(() => {
    if (invalide) return;
    if (!actifs) {
      setVue(undefined);
      return;
    }
    let actuel = true;
    const minuterie = setTimeout(() => {
      const demande = new URLSearchParams({ affaire, page: String(page), recherche: filtres.recherche });
      for (const type of types.split(",").filter(Boolean)) demande.append("type", type);
      if (debut) demande.set("debut", debut);
      if (fin) demande.set("fin", fin);
      appeler<Reponse>("GET", `/recherche?${demande}`).then(
        (r) => actuel && (setVue(r), setErreur(undefined)),
        (p: Error) => actuel && setErreur(p.message),
      );
    }, 300);
    return () => {
      actuel = false;
      clearTimeout(minuterie);
    };
  }, [affaire, types, filtres.recherche, debut, fin, invalide, actifs, page]);

  return (
    <section aria-label="Recherche dans l'affaire">
      <Titre nom="Recherche">
        Dans tous les résultats de l'affaire, datés ou non. Écrivez une question, ou remplissez les filtres.
      </Titre>
      <form className="question" onSubmit={(e) => void preparer(e)}>
        <label htmlFor="question">Question</label>
        <input
          id="question"
          name="question"
          type="text"
          required
          minLength={3}
          maxLength={300}
          autoComplete="off"
          placeholder="Quels fichiers ont été effacés le 12 mars 2026 ?"
        />
        <button disabled={enCours}>{enCours ? "Lecture de la question…" : "Préparer la recherche"}</button>
      </form>
      <p className="aide" role="status">
        {enCours ? "La première question peut prendre une à deux minutes." : avis}
      </p>
      <div className="filtres">
        <label>
          Résultats{" "}
          <select
            value=""
            onChange={(e) => changer({ types: [...filtres.types, e.target.value as TypeConstat] })}
          >
            <option value="">{filtres.types.length ? "En ajouter" : "Tous"}</option>
            {typesDeConstat
              .filter((t) => !filtres.types.includes(t))
              .map((t) => (
                <option key={t} value={t}>
                  {nommerType(t)}
                </option>
              ))}
          </select>
        </label>
        {filtres.types.map((t) => (
          <button
            key={t}
            type="button"
            className="discret"
            aria-label={`Retirer ${nommerType(t)}`}
            onClick={() => changer({ types: filtres.types.filter((x) => x !== t) })}
          >
            {nommerType(t)}
            <Icone de={X} />
          </button>
        ))}
        <label>
          Texte{" "}
          <input
            type="search"
            maxLength={200}
            value={filtres.recherche}
            onChange={(e) => changer({ recherche: e.target.value })}
          />
        </label>
        {(["debut", "fin"] as const).map((champ) => (
          <label key={champ}>
            {champ === "debut" ? "Du" : "au"}{" "}
            <input
              type="text"
              className="date"
              placeholder="jj/mm/aaaa hh:mm"
              value={filtres[champ]}
              aria-invalid={inversees || fausses.includes(champ)}
              aria-describedby="format-date"
              onChange={(e) => changer({ [champ]: e.target.value })}
            />
          </label>
        ))}
        {actifs && (
          <button
            type="button"
            className="discret"
            onClick={() => {
              changer(vides);
              setAvis(undefined);
            }}
          >
            Effacer les filtres
          </button>
        )}
      </div>
      <p id="format-date" className={invalide ? "erreur" : "cache"}>
        {inversees
          ? "La date de fin précède la date de début."
          : "Dates en UTC : jj/mm/aaaa, puis l'heure si besoin. Exemple : 11/09/2020 12:10."}
      </p>
      <Erreur message={erreur} />
      {actifs && !invalide && !vue && !erreur && <Attente />}
      {vue?.total === 0 && (
        <p className="vide">
          Aucun résultat avec ces filtres. Cela ne prouve pas une absence : la source voulue n'a peut-être
          pas été analysée.
        </p>
      )}
      {vue && vue.total > 0 && (
        <>
          <p className="aide">
            {vue.total.toLocaleString("fr")} {vue.total > 1 ? "résultats" : "résultat"}, du plus ancien au plus
            récent, puis ceux sans date. Heures en UTC.
          </p>
          <TableauConstats constats={vue.constats} preuves={preuves} nom="Résultats de la recherche" avecType />
          <Pages {...vue} page={page} aller={setPage} />
        </>
      )}
    </section>
  );
}
