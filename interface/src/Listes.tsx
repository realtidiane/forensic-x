import { ChevronRight, FolderPlus } from "lucide-react";
import { useState } from "react";
import { nommerOutil } from "./Analyses";
import {
  Attente, BarreGravites, compterGraves, Depuis, Erreur, EtatAnalyse, Icone, Titre, useTri,
} from "./composants";
import { formaterDate, formaterTaille, simplifier } from "./format";
import { glisser } from "./mouvement";
import { Trace } from "./Sceau";
import type { Activite, ActiviteDuRegistre, ResumeAffaire } from "./service";

export const nombre = (n: number) => n.toLocaleString("fr");

export const OuvrirUneAffaire = () => (
  <a className="action" href="#nouvelle">
    <Icone de={FolderPlus} />
    Ouvrir une affaire
  </a>
);

/** Une ligne par affaire, la plus récemment travaillée en tête. */
export function TableauDesAffaires(props: { affaires: ResumeAffaire[]; activite?: Activite }) {
  const suivies = new Map(props.activite?.affaires.map((a) => [a.affaire_id, a]));
  const derniere = (a: ResumeAffaire) => suivies.get(a.id)?.derniere ?? a.creee_le;
  const { triees, colonne, place } = useTri(
    [...props.affaires].sort((a, b) => derniere(b).localeCompare(derniere(a))),
    {
      affaire: (a) => a.reference,
      preuves: (a) => a.preuves,
      analyses: (a) => suivies.get(a.id)?.analyses ?? 0,
      alertes: (a) => compterGraves(suivies.get(a.id)?.alertes),
      activite: (a) => Date.parse(derniere(a)),
    },
  );
  return (
    <div className="defilement" tabIndex={0} role="region" aria-label="État des affaires">
      <table>
        <thead>
          <tr>
            {colonne("affaire", "Affaire")}
            {colonne("preuves", "Preuves", true)}
            {colonne("analyses", "Analyses", true)}
            {colonne("alertes", "Alertes par gravité")}
            {colonne("activite", "Dernière activité")}
          </tr>
        </thead>
        <tbody>
          {triees.map((a) => {
            const s = suivies.get(a.id);
            const alertes = Object.values(s?.alertes ?? {}).reduce((x, y) => x + y, 0);
            return (
              <tr key={a.id} className="vers" style={place(a.id)}>
                <td className="texte">
                  <a href={`#${a.id}`} className="nom mono preuve">
                    {a.reference}
                  </a>
                  <br />
                  {a.intitule}
                  {a.statut === "cloturee" && <small>Affaire clôturée</small>}
                </td>
                <td className="nombre">{nombre(a.preuves)}</td>
                <td className="nombre">
                  {nombre(s?.analyses ?? 0)}
                  {!!s?.en_cours && <small className="vif">{s.en_cours} en cours</small>}
                  {!!s?.echouees && (
                    <small className="incident">
                      {s.echouees} {s.echouees > 1 ? "échecs" : "échec"}
                    </small>
                  )}
                </td>
                <td style={{ minWidth: "10rem" }}>
                  {s && alertes > 0 ? (
                    <>
                      <BarreGravites gravites={s.alertes} />
                      <small>
                        {nombre(compterGraves(s.alertes))} graves sur {nombre(alertes)}
                      </small>
                    </>
                  ) : (
                    <small>{s?.cherchees ? "Aucune" : "Pas cherchées"}</small>
                  )}
                </td>
                <td className="date">{formaterDate(derniere(a))}</td>
              </tr>
            );
          })}
        </tbody>
      </table>
    </div>
  );
}

export function PageAffaires(props: {
  affaires?: ResumeAffaire[];
  activite?: Activite;
  erreur?: string;
  responsable: boolean;
}) {
  const [recherche, setRecherche] = useState("");
  const [statut, setStatut] = useState("");
  const vues = props.affaires?.filter(
    (a) =>
      (!statut || a.statut === statut) &&
      simplifier(`${a.reference} ${a.intitule} ${a.responsable}`).includes(simplifier(recherche.trim())),
  );
  return (
    <>
      <Titre nom="Affaires" actions={props.responsable && <OuvrirUneAffaire />}>
        {props.affaires?.length === 0
          ? props.responsable
            ? "Aucune affaire pour l'instant. Ouvrez la première pour y déposer des preuves."
            : "Aucune affaire pour l'instant. Un responsable doit vous donner accès à la sienne."
          : "Celles que vous pouvez ouvrir, la plus récemment travaillée en tête."}
      </Titre>
      <Erreur message={props.erreur} />
      {!vues && !props.erreur && <Attente />}
      {!!props.affaires?.length && (
        <div className="filtres">
          <label>
            Chercher{" "}
            <input type="search" value={recherche} onChange={(e) => setRecherche(e.target.value)} />
          </label>
          <label>
            Statut{" "}
            <select value={statut} onChange={(e) => setStatut(e.target.value)}>
              <option value="">Toutes</option>
              <option value="ouverte">Ouvertes</option>
              <option value="cloturee">Clôturées</option>
            </select>
          </label>
        </div>
      )}
      {vues && vues.length > 0 && <TableauDesAffaires affaires={vues} activite={props.activite} />}
      {!!props.affaires?.length && vues?.length === 0 && (
        <p className="vide">Aucune affaire avec ces filtres.</p>
      )}
    </>
  );
}

export function PagePreuves(props: {
  registre?: ActiviteDuRegistre;
  references: Map<string, string>;
  total: number;
  erreur?: string;
}) {
  const { registre, references } = props;
  const [recherche, setRecherche] = useState("");
  const [affaire, setAffaire] = useState("");
  const vues = registre?.preuves.filter(
    (p) =>
      (!affaire || p.affaire_id === affaire) &&
      simplifier(`${p.nom} ${p.nature} ${p.sha256}`).includes(simplifier(recherche.trim())),
  );
  const { triees, colonne, place } = useTri(vues ?? [], {
    nom: (p) => p.nom,
    affaire: (p) => references.get(p.affaire_id) ?? "",
    taille: (p) => p.taille,
    date: (p) => Date.parse(p.deposee_le),
  });
  return (
    <>
      <Titre nom="Preuves">
        {registre && registre.preuves.length < props.total
          ? `Les ${nombre(registre.preuves.length)} dernières déposées, sur ${nombre(props.total)} dans vos affaires.`
          : "Toutes celles de vos affaires, la dernière déposée en tête."}{" "}
        Une preuve se dépose dans son affaire.
      </Titre>
      <Erreur message={props.erreur} />
      {!registre && !props.erreur && <Attente />}
      {!!registre?.preuves.length && (
        <div className="filtres">
          <label>
            Nom, nature ou empreinte{" "}
            <input type="search" value={recherche} onChange={(e) => setRecherche(e.target.value)} />
          </label>
          <label>
            Affaire{" "}
            <select value={affaire} onChange={(e) => setAffaire(e.target.value)}>
              <option value="">Toutes</option>
              {[...references].map(([id, reference]) => (
                <option key={id} value={id}>
                  {reference}
                </option>
              ))}
            </select>
          </label>
        </div>
      )}
      {vues && vues.length === 0 && (
        <p className="vide">
          {registre?.preuves.length ? "Aucune preuve avec ces filtres." : "Aucune preuve pour l'instant."}
        </p>
      )}
      {vues && vues.length > 0 && (
        <div className="defilement" tabIndex={0} role="region" aria-label="Preuves de toutes les affaires">
          <table>
            <thead>
              <tr>
                {colonne("nom", "Preuve")}
                {colonne("affaire", "Affaire")}
                {colonne("taille", "Taille", true)}
                {colonne("date", "Déposée")}
                <th scope="col">Empreinte</th>
              </tr>
            </thead>
            <tbody>
              {triees.map((p) => (
                <tr key={p.id} className="vers" style={place(p.id)}>
                  <td className="texte">
                    <a className="nom mono" href={`#${p.affaire_id}/preuves/${p.id}`}>
                      {p.nom}
                    </a>
                    <small>{p.nature}</small>
                  </td>
                  <td className="mono preuve">{references.get(p.affaire_id)}</td>
                  <td className="nombre">{formaterTaille(p.taille)}</td>
                  <td>{formaterDate(p.deposee_le)}</td>
                  <td className="mono" title={p.sha256}>
                    <span className="releve-ligne">
                      <Trace sha256={p.sha256} />
                      {p.sha256.slice(0, 16)}…
                    </span>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </>
  );
}

const etatsVus = {
  "": () => true,
  actives: (a) => !a.finie_le,
  echouees: (a) => a.etat === "echouee",
  finies: (a) => a.etat === "terminee" || a.etat === "partielle",
} satisfies Record<string, (a: Activite["recentes"][number]) => boolean>;

export function PageAnalyses(props: {
  activite?: Activite;
  references: Map<string, string>;
  /** Le nom d'une preuve, s'il est connu. */
  preuves: Map<string, string>;
  erreur?: string;
}) {
  const { activite, references } = props;
  const [etat, setEtat] = useState<keyof typeof etatsVus>("");
  const vues = activite?.recentes.filter(etatsVus[etat]);
  return (
    <>
      <Titre nom="Analyses">
        Les plus récentes de toutes vos affaires. Les moteurs travaillent l'un après l'autre.
      </Titre>
      <Erreur message={props.erreur} />
      {!activite && !props.erreur && <Attente />}
      {!!activite?.recentes.length && (
        <div className="filtres">
          <div className="segments" role="group" aria-label="État">
            {([["", "Toutes"], ["actives", "En cours"], ["echouees", "En échec"], ["finies", "Finies"]] as const).map(
              ([code, nom]) => (
                <button key={code} aria-pressed={etat === code} onClick={() => glisser(() => setEtat(code), "tri")}>
                  {nom}
                </button>
              ),
            )}
          </div>
        </div>
      )}
      {vues?.length === 0 && (
        <p className="vide">
          {activite?.recentes.length
            ? "Aucune analyse dans cet état."
            : "Aucune analyse pour l'instant. Une analyse se lance depuis une copie de travail, dans l'écran Preuves d'une affaire."}
        </p>
      )}
      {vues && vues.length > 0 && (
        <div className="defilement" tabIndex={0} role="region" aria-label="Analyses de toutes les affaires">
          <table>
            <thead>
              <tr>
                <th scope="col">Moteur</th>
                <th scope="col">Affaire et preuve</th>
                <th scope="col">État</th>
                <th scope="col">Alertes</th>
                <th scope="col">Demandée</th>
                <th scope="col">
                  <span className="cache">Ouvrir</span>
                </th>
              </tr>
            </thead>
            <tbody>
              {vues.map((a) => (
                <tr key={a.id} className="vers">
                  <td>
                    <a className="nom" href={`#${a.affaire_id}/analyses${a.constats ? `/${a.id}` : ""}`}>
                      {nommerOutil(a.outil)}
                    </a>
                  </td>
                  <td className="texte">
                    <span className="mono preuve">{references.get(a.affaire_id)}</span>
                    <small className="mono">{props.preuves.get(a.preuve_id)}</small>
                  </td>
                  <td className="texte">
                    <EtatAnalyse analyse={a} />
                    {!a.finie_le && (
                      <small>
                        depuis <Depuis instant={a.demandee_le} />
                      </small>
                    )}
                    {a.etat === "echouee" && <small>{a.message}</small>}
                  </td>
                  <td style={{ minWidth: "8rem" }}>
                    {a.gravites ? (
                      <>
                        <BarreGravites gravites={a.gravites} />
                        <small>{nombre(compterGraves(a.gravites))} graves</small>
                      </>
                    ) : null}
                  </td>
                  <td>{formaterDate(a.demandee_le)}</td>
                  <td className="nombre">
                    <Icone de={ChevronRight} />
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </>
  );
}
