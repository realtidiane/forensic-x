import { useEffect, useState } from "react";
import { choisirLigne, dernieres, instant, nommerOutil, nommerType, Pages } from "./Analyses";
import { decrire } from "./Chronologie";
import { Attente, Erreur, Gravite } from "./composants";
import { completer } from "./Details";
import { DetailConstat } from "./DetailConstat";
import { ListeDesPreuves, useJournal } from "./Preuves";
import { Etiquette } from "./Sceau";
import {
  type Affaire, type Analyse, appeler, type Constat, type ConstatDate, type Preuve, type TypeConstat,
} from "./service";

/** Trois volets : les preuves, ce qu'elles contiennent, le détail. */
export function ParPreuve(props: { affaire: Affaire; analyses: Analyse[]; choisie?: string }) {
  const { affaire, analyses } = props;
  const journal = useJournal(affaire);
  const preuves = [...affaire.preuves].reverse();
  const preuve = preuves.find((p) => p.id === props.choisie) ?? preuves[0];
  if (!preuve) return <p className="vide">Aucune preuve dans cette affaire.</p>;
  return (
    <div className="trois-volets">
      <ListeDesPreuves
        affaire={affaire}
        analyses={analyses}
        journal={journal}
        choisie={preuve}
        vers="comprendre/preuve"
      />
      <Contenu
        key={preuve.id}
        affaire={affaire}
        preuve={preuve}
        analyses={dernieres(analyses).filter((a) => a.preuve_id === preuve.id && a.constats)}
      />
    </div>
  );
}

/** Ce que les moteurs ont relevé dans la preuve, et le détail de ce qu'on y choisit. */
function Contenu({ affaire, preuve, analyses }: { affaire: Affaire; preuve: Preuve; analyses: Analyse[] }) {
  const onglets = analyses.flatMap((analyse) =>
    Object.entries(analyse.constats ?? {}).map(([type, n]) => ({ analyse, type: type as TypeConstat, n })),
  );
  const [cle, setCle] = useState<string>();
  const [recherche, setRecherche] = useState("");
  const [page, setPage] = useState(0);
  const [vue, setVue] = useState<{ total: number; par_page: number; constats: ConstatDate[] }>();
  const [erreur, setErreur] = useState<string>();
  const [choisi, setLu] = useState<ConstatDate>();
  const lu = choisi && vue?.constats.includes(choisi) ? choisi : undefined;
  const cleDe = (o: (typeof onglets)[number]) => `${o.analyse.id} ${o.type}`;
  const actif = onglets.find((o) => cleDe(o) === cle) ?? onglets[0];
  useEffect(() => {
    if (!actif) return;
    const { analyse, type } = actif;
    let actuel = true;
    const minuterie = setTimeout(() => {
      const demande = new URLSearchParams({ type, recherche, page: String(page) });
      appeler<{ total: number; par_page: number; constats: Constat[] }>(
        "GET",
        `/analyses/${analyse.id}/constats?${demande}`,
      ).then(
        (r) => {
          if (!actuel) return;
          setVue({ ...r, constats: r.constats.map((c) => completer(c, analyse, preuve, type)) });
          setErreur(undefined);
        },
        (e: Error) => actuel && setErreur(e.message),
      );
    }, 200);
    return () => {
      actuel = false;
      clearTimeout(minuterie);
    };
  }, [actif?.analyse.id, actif?.type, recherche, page, preuve.avance_s]);
  if (!actif)
    return (
      <>
        <section className="v-contenu" aria-label={`Contenu de ${preuve.nom}`}>
          <p className="vide">
            Rien à lire pour l'instant : aucune analyse de cette preuve n'est finie.{" "}
            <a href={`#${affaire.id}/preuves/${preuve.id}`}>Préparer son analyse</a>
          </p>
        </section>
        <div className="v-detail" tabIndex={0} role="region" aria-label="Détail">
          <Etiquette preuve={preuve} reference={affaire.reference} />
        </div>
      </>
    );
  const datee = vue?.constats.some((c) => c.date);
  const plusieurs = new Set(onglets.map((o) => o.analyse.id)).size > 1;
  return (
    <>
      <section className="v-contenu" aria-label={`Contenu de ${preuve.nom}`}>
        <div className="onglets" role="group" aria-label="Sortes de constats">
          {onglets.map((o) => (
            <button
              key={cleDe(o)}
              aria-pressed={o === actif}
              title={nommerOutil(o.analyse.outil)}
              onClick={() => {
                setCle(cleDe(o));
                setVue(undefined);
                setPage(0);
              }}
            >
              {nommerType(o.type)} <small>{o.n.toLocaleString("fr")}</small>
            </button>
          ))}
        </div>
        <div className="filtres">
          <input
            type="search"
            placeholder="Chercher dans ces constats"
            aria-label="Chercher dans ces constats"
            value={recherche}
            onChange={(e) => {
              setRecherche(e.target.value);
              setPage(0);
            }}
          />
          {plusieurs && <small>Lus par {nommerOutil(actif.analyse.outil)}</small>}
          <a className="fin" href={`#${affaire.id}/analyses/${actif.analyse.id}`}>
            Tous les filtres
          </a>
        </div>
        <Erreur message={erreur} />
        {!vue && !erreur && <Attente />}
        {vue?.total === 0 && <p className="vide">Aucun constat ne contient ce texte.</p>}
        {vue && vue.total > 0 && (
          <>
            <div className="defilement" tabIndex={0} role="region" aria-label="Constats de la preuve">
              <table>
                <thead>
                  <tr>
                    <th scope="col" className="nombre">N°</th>
                    {datee && <th scope="col">Date (UTC)</th>}
                    {actif.type === "alerte" && <th scope="col">Gravité</th>}
                    <th scope="col">Constat</th>
                  </tr>
                </thead>
                <tbody>
                  {vue.constats.map((c) => (
                    <tr
                      key={c.numero}
                      className={c === lu ? "choisissable choisie" : "choisissable"}
                      onClick={(e) => choisirLigne(e, () => setLu(c))}
                    >
                      <td className="nombre">
                        <button className="nu heure" aria-label={`Voir le constat ${c.numero}`} onClick={() => setLu(c)}>
                          {c.numero}
                        </button>
                      </td>
                      {datee && <td className="mono">{instant(c.date)}</td>}
                      {actif.type === "alerte" && (
                        <td>
                          <Gravite code={String(c.donnees.gravite)} />
                        </td>
                      )}
                      <td className="texte">{decrire(c, true)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
            <Pages {...vue} page={page} aller={setPage} />
          </>
        )}
      </section>
      <div className="v-detail" tabIndex={0} role="region" aria-label="Détail">
        {lu ? (
          <DetailConstat constat={lu} preuve={preuve.nom} fermer={() => setLu(undefined)} />
        ) : (
          <Etiquette preuve={preuve} reference={affaire.reference} />
        )}
      </div>
    </>
  );
}
