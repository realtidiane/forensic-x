import { useEffect, useState } from "react";
import { gravite as nommerGravite, instant } from "./Analyses";
import { BarreGravites, Erreur } from "./composants";
import { appeler, type ResumeAlertes } from "./service";

/** Ce que l'analyste a choisi de voir. `null` : pas de filtre. */
export interface Tri {
  vue: "regles" | "liste";
  gravite: string | null;
  machine: string | null;
  regle: string | null;
}
export const triVide: Tri = { vue: "regles", gravite: null, machine: null, regle: null };

function useResume(analyse: string, recherche: string, gravite: string | null, machine: string | null) {
  const [resume, setResume] = useState<ResumeAlertes>();
  const [erreur, setErreur] = useState<string>();
  useEffect(() => {
    let actuel = true;
    const minuterie = setTimeout(() => {
      const filtres = new URLSearchParams({ recherche });
      if (gravite !== null) filtres.set("gravite", gravite);
      if (machine !== null) filtres.set("machine", machine);
      appeler<ResumeAlertes>("GET", `/analyses/${analyse}/alertes?${filtres}`).then(
        (r) => actuel && (setResume(r), setErreur(undefined)),
        (e: Error) => actuel && setErreur(e.message),
      );
    }, 200);
    return () => {
      actuel = false;
      clearTimeout(minuterie);
    };
  }, [analyse, recherche, gravite, machine]);
  return { resume, erreur };
}

const nombre = (n: number) => n.toLocaleString("fr");

/** Le compte par gravité sert de résumé et de filtre. Il porte toujours sur toute l'analyse. */
export function FiltresAlertes(props: {
  analyse: string;
  tri: Tri;
  changer: (suite: Partial<Tri>) => void;
}) {
  const { tri, changer } = props;
  const { resume, erreur } = useResume(props.analyse, "", null, null);
  if (!resume) return <Erreur message={erreur} />;
  return (
    <>
      <BarreGravites
        gravites={Object.fromEntries(resume.gravites.map((g) => [g.gravite, g.nombre]))}
      />
      <div className="filtres alertes">
        <div role="group" aria-label="Gravité" className="boutons">
          {resume.gravites.map((g) => (
            <button
              key={g.gravite}
              className={g.gravite === tri.gravite ? undefined : "discret"}
              aria-pressed={g.gravite === tri.gravite}
              onClick={() => changer({ gravite: g.gravite === tri.gravite ? null : g.gravite })}
            >
              {nommerGravite(g.gravite)} : {nombre(g.nombre)}
            </button>
          ))}
        </div>
        <label>
          Machine{" "}
          <select
            value={tri.machine === null ? "" : `=${tri.machine}`}
            onChange={(e) => changer({ machine: e.target.value ? e.target.value.slice(1) : null })}
          >
            <option value="">Toutes</option>
            {resume.machines.map((m) => (
              <option key={m.machine} value={`=${m.machine}`}>
                {m.machine || "Non précisée"} ({nombre(m.nombre)})
              </option>
            ))}
          </select>
        </label>
        <div role="group" aria-label="Présentation" className="boutons">
          {(["regles", "liste"] as const).map((vue) => (
            <button
              key={vue}
              className={vue === tri.vue ? undefined : "discret"}
              aria-pressed={vue === tri.vue}
              onClick={() => changer({ vue, regle: null })}
            >
              {vue === "regles" ? "Par règle" : "Une par une"}
            </button>
          ))}
        </div>
      </div>
      {tri.regle !== null && (
        <p>
          Règle : {tri.regle}{" "}
          <button className="discret" onClick={() => changer({ vue: "regles", regle: null, gravite: null })}>
            Revenir aux règles
          </button>
        </p>
      )}
    </>
  );
}

export function ReglesAlertes(props: {
  analyse: string;
  recherche: string;
  tri: Tri;
  ouvrir: (regle: string, gravite: string) => void;
}) {
  const { gravite, machine } = props.tri;
  const { resume, erreur } = useResume(props.analyse, props.recherche, gravite, machine);
  if (erreur || !resume) return <Erreur message={erreur} />;
  if (resume.regles.length === 0) return <p className="vide">Aucun résultat.</p>;
  const total = resume.regles.reduce((somme, r) => somme + r.nombre, 0);
  const maximum = Math.max(...resume.regles.map((r) => r.nombre));
  return (
    <>
      <p className="aide" role="status">
        {nombre(total)} {total > 1 ? "alertes" : "alerte"}, {nombre(resume.regles.length)}{" "}
        {resume.regles.length > 1 ? "règles" : "règle"}. Heures en UTC. Une alerte est un indice à
        vérifier, et une règle rare peut compter plus qu'une règle fréquente.
      </p>
      <div className="defilement" tabIndex={0} role="region" aria-label="Alertes par règle">
        <table>
          <thead>
            <tr>
              <th scope="col">Gravité</th>
              <th scope="col">Règle</th>
              <th scope="col" className="nombre">
                Machines
              </th>
              <th scope="col">Première et dernière</th>
              <th scope="col">Alertes</th>
            </tr>
          </thead>
          <tbody>
            {resume.regles.map((r) => (
              <tr key={`${r.gravite} ${r.regle}`}>
                <td>
                  <span className={`gravite ${r.gravite}`}>{nommerGravite(r.gravite)}</span>
                </td>
                <td className="texte">{r.regle}</td>
                <td className="nombre">{nombre(r.machines)}</td>
                <td>
                  {instant(r.premiere)}
                  {r.derniere !== r.premiere && <small>{instant(r.derniere)}</small>}
                </td>
                <td>
                  <button
                    className="discret"
                    aria-label={`Voir ${r.nombre} fois : ${r.regle}`}
                    onClick={() => props.ouvrir(r.regle, r.gravite)}
                  >
                    Voir ({nombre(r.nombre)})
                  </button>
                  <span className="volume" style={{ width: `${(r.nombre / maximum) * 8}rem` }} />
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </>
  );
}
