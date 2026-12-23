import { FolderOpen } from "lucide-react";
import { nommerOutil } from "./Analyses";
import { BarreGravites, Carte, compterGraves, Depuis, Erreur, EtatAnalyse, Icone, Tuile } from "./composants";
import { formaterDate } from "./format";
import type { Activite, ResumeAffaire } from "./service";

const nombre = (n: number) => n.toLocaleString("fr");

/** Le tableau de bord : ce qui tourne, ce qui demande une action, et où en est chaque affaire. */
export function Accueil(props: {
  affaires?: ResumeAffaire[];
  activite?: Activite;
  erreur?: string;
  responsable: boolean;
}) {
  const { affaires, activite } = props;
  if (!affaires) return <Erreur message={props.erreur} />;
  if (affaires.length === 0)
    return (
      <>
        <h1>Tableau de bord</h1>
        <p className="vide">
          {props.responsable
            ? "Aucune affaire pour l'instant. Ouvrez la première depuis le menu : vous pourrez ensuite y déposer des preuves et lancer des analyses."
            : "Aucune affaire pour l'instant. Un responsable doit vous donner accès à la sienne."}
        </p>
      </>
    );
  const suivies = new Map(activite?.affaires.map((a) => [a.affaire_id, a]));
  const total = (lire: (a: Activite["affaires"][number]) => number) =>
    activite?.affaires.reduce((somme, a) => somme + lire(a), 0) ?? 0;
  const ouvertes = affaires.filter((a) => a.statut === "ouverte");
  const references = new Map(affaires.map((a) => [a.id, a]));
  const encours = activite?.recentes.filter((a) => !a.finie_le) ?? [];
  const finies = activite?.recentes.filter((a) => a.finie_le).slice(0, 7) ?? [];
  const echouees = total((a) => a.echouees);
  const actives = total((a) => a.en_cours);
  const recentes = (a: ResumeAffaire) => suivies.get(a.id)?.derniere ?? a.creee_le;
  const preuves = affaires.reduce((n, a) => n + a.preuves, 0);
  const triees = [...affaires].sort((a, b) => recentes(b).localeCompare(recentes(a)));

  const ligne = (a: Activite["recentes"][number]) => (
    <a href={`#${a.affaire_id}/analyses${a.constats ? `/${a.id}` : ""}`}>
      <span className="deux">
        <strong>{nommerOutil(a.outil)}</strong>
        <small>
          {references.get(a.affaire_id)?.reference}
          {a.finie_le && `, ${formaterDate(a.finie_le)}`}
        </small>
      </span>
      <span className="deux">
        <EtatAnalyse analyse={a} />
        {!a.finie_le && (
          <small>
            depuis <Depuis instant={a.demandee_le} />
          </small>
        )}
        {compterGraves(a.gravites) > 0 && (
          <small className="incident">
            {nombre(compterGraves(a.gravites))}{" "}
            {compterGraves(a.gravites) > 1 ? "alertes graves" : "alerte grave"}
          </small>
        )}
      </span>
    </a>
  );

  return (
    <>
      <h1>Tableau de bord</h1>
      <Erreur message={props.erreur} />
      <div className="tuiles">
        <Tuile
          libelle="Analyses en cours"
          valeur={actives}
          detail={actives > 1 ? "l'une après l'autre" : undefined}
          ton={actives ? "vif" : undefined}
        />
        <Tuile
          libelle="Échecs à reprendre"
          valeur={echouees}
          ton={echouees ? "incident" : undefined}
        />
        <Tuile
          libelle="Alertes graves"
          valeur={total((a) => compterGraves(a.alertes))}
          detail="critiques et élevées"
        />
        <Tuile libelle="Constats relevés" valeur={total((a) => a.constats)} />
        <Tuile
          libelle={ouvertes.length > 1 ? "Affaires ouvertes" : "Affaire ouverte"}
          valeur={ouvertes.length}
          detail={`${nombre(preuves)} ${preuves > 1 ? "preuves" : "preuve"} au coffre`}
        />
      </div>
      <div className="grille">
        <Carte titre="Où en sont les affaires">
          <div className="defilement" tabIndex={0} role="region" aria-label="État des affaires">
            <table>
              <thead>
                <tr>
                  <th scope="col">Affaire</th>
                  <th scope="col" className="nombre">
                    Analyses
                  </th>
                  <th scope="col">Alertes par gravité</th>
                  <th scope="col">Dernière activité</th>
                </tr>
              </thead>
              <tbody>
                {triees.map((a) => {
                  const s = suivies.get(a.id);
                  return (
                    <tr key={a.id}>
                      <td className="texte">
                        <a href={`#${a.id}`}>{a.reference}</a>
                        <small>{a.intitule}</small>
                        <small>
                          {nombre(a.preuves)} {a.preuves > 1 ? "preuves" : "preuve"}
                          {a.statut === "cloturee" && ", affaire clôturée"}
                        </small>
                      </td>
                      <td className="nombre">
                        {nombre(s?.analyses ?? 0)}
                        {!!s?.echouees && (
                          <small className="incident">
                            {s.echouees} {s.echouees > 1 ? "échecs" : "échec"}
                          </small>
                        )}
                      </td>
                      <td>
                        {s && Object.keys(s.alertes).length > 0 ? (
                          <>
                            <BarreGravites gravites={s.alertes} />
                            <small>
                              {nombre(compterGraves(s.alertes))} graves sur{" "}
                              {nombre(Object.values(s.alertes).reduce((x, y) => x + y, 0))}
                            </small>
                          </>
                        ) : (
                          <small>Aucune</small>
                        )}
                      </td>
                      <td className="date">{formaterDate(recentes(a))}</td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </Carte>
        <div className="pile">
          <Carte titre="En ce moment">
            {encours.length === 0 ? (
              <p className="aide">
                Les moteurs sont libres. Une analyse se lance depuis une copie de travail, dans
                l'onglet Preuves d'une affaire.
              </p>
            ) : (
              <ul className="rangs">
                {encours.map((a) => (
                  <li key={a.id}>
                    {ligne(a)}
                    {a.etat === "en_cours" && <div className="balayage" />}
                  </li>
                ))}
              </ul>
            )}
          </Carte>
          <Carte titre="Dernières analyses finies">
            {finies.length === 0 ? (
              <p className="aide">
                <Icone de={FolderOpen} /> Aucune analyse finie.
              </p>
            ) : (
              <ul className="rangs">
                {finies.map((a) => (
                  <li key={a.id}>{ligne(a)}</li>
                ))}
              </ul>
            )}
          </Carte>
        </div>
      </div>
    </>
  );
}
