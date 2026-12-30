import { useEffect, useState } from "react";
import { TableauConstats } from "./Chronologie";
import { Attente, Erreur, Titre } from "./composants";
import { insecables } from "./format";
import { appeler, type Piste, type Preuve } from "./service";

/** Ce que des règles fixes proposent de vérifier. Le journal change `version` à chaque action. */
export function Pistes(props: { affaire: string; preuves: Preuve[]; version: unknown }) {
  const { affaire, preuves, version } = props;
  const [pistes, setPistes] = useState<Piste[]>();
  const [erreur, setErreur] = useState<string>();

  useEffect(() => {
    let actuel = true;
    appeler<Piste[]>("GET", `/pistes?${new URLSearchParams({ affaire })}`).then(
      (r) => actuel && (setPistes(r), setErreur(undefined)),
      (e: Error) => actuel && setErreur(e.message),
    );
    return () => {
      actuel = false;
    };
  }, [affaire, version]);

  return (
    <section aria-label="Pistes à vérifier">
      <Titre nom="Pistes">
        Des vérifications proposées par des règles fixes, d'après les constats de l'affaire. Une
        piste est une question, pas une conclusion : elle n'entre pas dans le rapport.
      </Titre>
      <Erreur message={erreur} />
      {!pistes && !erreur && <Attente />}
      {pistes && (
        <p className="aide">
          Dix règles seulement : script déposé sur un site puis appelé, journal vidé, archive
          effacée, support USB branché après une archive, support formaté, autres machines à regarder, document au
          faux nom, courriels effacés, adresse de courriel trompeuse, compte de stockage en ligne.
          Au plus dix pistes par règle. L'absence de piste ne dit pas qu'il n'y a rien. Heures en UTC.
        </p>
      )}
      {pistes?.length === 0 && <p className="vide">Aucune piste avec les analyses finies.</p>}
      <ul className="liens">
        {pistes?.map((p) => (
          <FichePiste key={`${p.code} ${p.verifier} ${p.raison}`} piste={p} preuves={preuves} />
        ))}
      </ul>
    </section>
  );
}

function FichePiste({ piste, preuves }: { piste: Piste; preuves: Preuve[] }) {
  const [ouvert, setOuvert] = useState(false);
  const { length } = piste.constats;
  return (
    <li>
      <h2 className="piste">{insecables(piste.verifier)}</h2>
      <p>{insecables(piste.raison)}</p>
      {ouvert && <TableauConstats constats={piste.constats} preuves={preuves} nom="Constats de la piste" />}
      <div className="boutons">
        <button className="discret" aria-expanded={ouvert} onClick={() => setOuvert(!ouvert)}>
          {ouvert ? "Masquer" : "Voir"} {length > 1 ? `les ${length} constats` : "le constat"}
        </button>
      </div>
    </li>
  );
}
