import { type FormEvent, useEffect, useState } from "react";
import { Titre, valeurs } from "./composants";
import type { Agir } from "./Preuves";
import { type Affaire, appeler, type Moi, type Personne } from "./service";

/** Qui peut ouvrir l'affaire. */
export function Acces(props: { affaire: Affaire; moi: Moi; modifiable: boolean; agir: Agir }) {
  const { affaire, modifiable, agir } = props;
  const [connus, setConnus] = useState<Personne[]>([]);
  useEffect(() => {
    if (modifiable)
      appeler<Personne[]>("GET", "/utilisateurs").then(setConnus, () => setConnus([]));
  }, [modifiable]);

  const candidats = connus.filter((c) => !affaire.membres.some((m) => m.sujet === c.sujet));
  async function ajouter(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    const corps = valeurs(e.currentTarget);
    await agir(() => appeler("POST", `/affaires/${affaire.id}/membres`, corps), "Accès donné.");
  }

  return (
    <>
      <Titre nom="Accès">
        Les personnes qui peuvent ouvrir cette affaire. Un auditeur les lit toutes sans figurer ici.
      </Titre>
      <ul className="membres">
        {affaire.membres.map((m) => (
          <li key={m.sujet}>
            <span>
              {m.nom} <small>{m.identifiant}</small>
            </span>
            {modifiable && m.sujet !== props.moi.sujet && (
              <button
                className="discret"
                onClick={() =>
                  agir(
                    () => appeler("DELETE", `/affaires/${affaire.id}/membres/${encodeURIComponent(m.sujet)}`),
                    "Accès retiré.",
                  )
                }
              >
                Retirer l'accès
              </button>
            )}
          </li>
        ))}
      </ul>
      {modifiable &&
        (candidats.length > 0 ? (
          <form className="ligne" onSubmit={ajouter}>
            <label>
              Personne{" "}
              <select name="sujet">
                {candidats.map((c) => (
                  <option key={c.sujet} value={c.sujet}>
                    {c.nom} ({c.identifiant})
                  </option>
                ))}
              </select>
            </label>
            <button>Donner accès</button>
          </form>
        ) : (
          <p className="aide">
            Personne d'autre à ajouter. Une personne apparaît ici après sa première connexion.
          </p>
        ))}
    </>
  );
}
