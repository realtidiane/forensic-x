import { Check, CircleAlert } from "lucide-react";
import { useEffect, useState } from "react";
import { nommerOutil } from "./Analyses";
import {
  Attente, BarreGravites, compterGraves, Depuis, Erreur, EtatAnalyse, type Gravites, Panneau, Pastille, Titre,
  Tuile, Volet,
} from "./composants";
import { formaterDate, formaterTaille, nommerAction } from "./format";
import { nombre, OuvrirUneAffaire, TableauDesAffaires } from "./Listes";
import { FriseDesOperations, habitude } from "./Operations";
import { type Activite, type ActiviteDuRegistre, appeler, type Operations, type ResumeAffaire } from "./service";

const AFFAIRES_VUES = 6;

/** Relit les opérations quand une analyse change d'état, et l'état des moteurs de temps en temps. */
function useOperations(version: string) {
  const [vue, setVue] = useState<Operations>();
  useEffect(() => {
    let actuel = true;
    const lire = () => {
      if (document.hidden) return;
      // Secondaire : le reste du tableau de bord se lit sans la frise.
      appeler<Operations>("GET", "/analyses/operations").then(
        (r) => actuel && setVue(r),
        () => undefined,
      );
    };
    lire();
    const minuterie = setInterval(lire, 30_000);
    return () => {
      actuel = false;
      clearInterval(minuterie);
    };
  }, [version]);
  return vue;
}

/** Le tableau de bord : ce qui tourne, ce qui demande une action, et où en est chaque affaire. */
export function Accueil(props: {
  affaires?: ResumeAffaire[];
  activite?: Activite;
  registre?: ActiviteDuRegistre;
  references: Map<string, string>;
  preuves: Map<string, string>;
  erreur?: string;
  responsable: boolean;
}) {
  const { affaires, activite, registre, references, preuves } = props;
  const operations = useOperations(activite?.recentes.map((a) => a.id + a.etat).join() ?? "");
  const ouvrir = props.responsable && <OuvrirUneAffaire />;
  if (!affaires) return props.erreur ? <Erreur message={props.erreur} /> : <Attente />;
  if (affaires.length === 0)
    return (
      <>
        <Titre nom="Tableau de bord" actions={ouvrir} />
        <p className="vide">
          {props.responsable
            ? "Aucune affaire pour l'instant. Ouvrez la première : vous pourrez ensuite y déposer des preuves et lancer des analyses."
            : "Aucune affaire pour l'instant. Un responsable doit vous donner accès à la sienne."}
        </p>
      </>
    );

  const total = (lire: (a: Activite["affaires"][number]) => number) =>
    activite?.affaires.reduce((somme, a) => somme + lire(a), 0) ?? 0;
  const ouvertes = affaires.filter((a) => a.statut === "ouverte");
  const cloturees = affaires.length - ouvertes.length;
  const encours = activite?.recentes.filter((a) => !a.finie_le) ?? [];
  const attente = encours.filter((a) => a.etat === "en_attente").length;
  const echouees = total((a) => a.echouees);
  const actives = total((a) => a.en_cours);
  const nombrePreuves = affaires.reduce((n, a) => n + a.preuves, 0);
  const gravites: Gravites = {};
  for (const a of activite?.affaires ?? [])
    for (const [code, n] of Object.entries(a.alertes)) gravites[code] = (gravites[code] ?? 0) + n;
  const critiques = gravites.critical ?? 0;

  return (
    <>
      <Titre nom="Tableau de bord" actions={ouvrir} />
      <Erreur message={props.erreur} />
      <div className="tuiles">
        <Tuile
          libelle={ouvertes.length > 1 ? "Affaires ouvertes" : "Affaire ouverte"}
          valeur={ouvertes.length}
          detail={cloturees ? `${nombre(cloturees)} ${cloturees > 1 ? "clôturées" : "clôturée"}` : "aucune clôturée"}
          vers="#affaires"
        />
        <Tuile
          libelle={actives > 1 ? "Analyses en cours" : "Analyse en cours"}
          valeur={actives}
          detail={actives ? `${attente || "aucune"} en attente` : "les moteurs sont libres"}
          ton={actives ? "vif" : undefined}
          vers="#analyses"
        />
        <Tuile
          libelle={echouees > 1 ? "Analyses échouées" : "Analyse échouée"}
          valeur={echouees}
          detail={echouees ? "à reprendre" : "rien à reprendre"}
          ton={echouees ? "incident" : undefined}
          vers="#analyses"
        />
        <Tuile
          libelle="Alertes graves"
          valeur={compterGraves(gravites)}
          detail={
            total((a) => a.cherchees)
              ? `${nombre(critiques)} ${critiques > 1 ? "critiques" : "critique"}, ${nombre(gravites.high ?? 0)} élevées`
              : "pas encore cherchées"
          }
        />
        <Tuile
          libelle={nombrePreuves > 1 ? "Preuves au coffre" : "Preuve au coffre"}
          valeur={nombrePreuves}
          detail={
            registre && registre.preuves.length === nombrePreuves
              ? formaterTaille(registre.preuves.reduce((n, p) => n + p.taille, 0))
              : undefined
          }
          vers="#preuves"
        />
      </div>
      <div className="grille">
        <div className="pile">
          {operations && (
            <Panneau
              titre={`Opérations des ${operations.jours} derniers jours`}
              action={<a href="#analyses">Toutes les analyses</a>}
              nu
            >
              <FriseDesOperations vue={operations} references={references} />
            </Panneau>
          )}
          <Panneau
            titre="Affaires actives"
            action={<a href="#affaires">Toutes les affaires</a>}
            nu
          >
            {ouvertes.length ? (
              <TableauDesAffaires
                affaires={[...ouvertes]
                  .sort((a, b) => dernier(activite, b).localeCompare(dernier(activite, a)))
                  .slice(0, AFFAIRES_VUES)}
                activite={activite}
              />
            ) : (
              <p className="vide">Toutes les affaires sont clôturées.</p>
            )}
          </Panneau>
        </div>
        <div className="pile">
          <Volet titre="En ce moment">
            {encours.length === 0 ? (
              <p className="aide">
                Rien ne tourne. Une analyse se lance depuis une copie de travail, dans l'écran Preuves
                d'une affaire.
              </p>
            ) : (
              <ul className="travaux">
                {encours.slice(0, 5).map((a) => {
                  const operation = operations?.operations.find((o) => o.id === a.id);
                  const usuel = operations && habitude(operations.operations, a.outil);
                  return (
                    <li key={a.id} className={a.etat}>
                      <a href={`#${a.affaire_id}/analyses`}>
                        <strong>{nommerOutil(a.outil)}</strong>
                        {a.etat === "en_cours" ? (
                          <span className="mono">
                            <Depuis instant={operation?.debut ?? a.demandee_le} />
                          </span>
                        ) : (
                          <EtatAnalyse analyse={a} />
                        )}
                      </a>
                      <small className="mono">{preuves.get(a.preuve_id) ?? references.get(a.affaire_id)}</small>
                      {a.etat === "en_cours" && (
                        <>
                          <div className="balayage" />
                          {usuel && <small>D'habitude {usuel}, selon la taille</small>}
                        </>
                      )}
                    </li>
                  );
                })}
              </ul>
            )}
          </Volet>
          {Object.keys(gravites).length > 0 && (
            <Volet titre="Alertes par gravité">
              <BarreGravites gravites={gravites} legende />
            </Volet>
          )}
          {operations && (
            <Volet titre="Moteurs d'analyse">
              <div className="moteurs">
                {operations.moteurs.map((m) => (
                  <Pastille
                    key={m.outil}
                    ton={m.vie === "occupe" ? "vif" : m.vie === "pret" ? "succes" : "incident"}
                    icone={m.vie === "occupe" ? undefined : m.vie === "pret" ? Check : CircleAlert}
                  >
                    {nommerOutil(m.outil)}
                    {m.vie !== "pret" && (m.vie === "occupe" ? <span className="cache">, au travail</span> : ", muet")}
                  </Pastille>
                ))}
              </div>
            </Volet>
          )}
          {!!registre?.preuves.length && (
            <Volet titre="Dernières preuves">
              <ul className="rangs">
                {registre.preuves.slice(0, 5).map((p) => (
                  <li key={p.id}>
                    <a href={`#${p.affaire_id}/preuves/${p.id}`}>
                      <span className="deux">
                        <span className="mono">{p.nom}</span>
                        <small>
                          {references.get(p.affaire_id)}, {formaterDate(p.deposee_le)}
                        </small>
                      </span>
                      <small>{formaterTaille(p.taille)}</small>
                    </a>
                  </li>
                ))}
              </ul>
            </Volet>
          )}
          {!!registre?.gestes.length && (
            <Volet titre="Activité récente">
              <ol className="chaine courte">
                {registre.gestes.slice(0, 6).map((g) => (
                  <li key={g.sequence} className={g.action.startsWith("incident") ? "incident" : undefined}>
                    <div>
                      <strong>{nommerAction(g.action)}</strong>
                      {", "}
                      <a className="mono preuve" href={`#${g.affaire_id}/journal`}>
                        {references.get(g.affaire_id)}
                      </a>
                      <br />
                      <small>
                        <time dateTime={g.date_utc}>{formaterDate(g.date_utc)}</time>, {g.acteur.split(" (")[0]}
                      </small>
                    </div>
                  </li>
                ))}
              </ol>
            </Volet>
          )}
        </div>
      </div>
    </>
  );
}

const dernier = (activite: Activite | undefined, a: ResumeAffaire) =>
  activite?.affaires.find((x) => x.affaire_id === a.id)?.derniere ?? a.creee_le;
