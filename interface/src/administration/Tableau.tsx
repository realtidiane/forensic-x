import { Check, CircleAlert, TriangleAlert } from "lucide-react";
import { useState } from "react";
import { nommerOutil } from "../Analyses";
import { Panneau, Depuis, Erreur, Icone, Pastille, Tuile } from "../composants";
import { formaterDate, formaterTaille } from "../format";
import { Entrees } from "./Journal";
import { accorder, useLecture } from "./outils";
import { type EntreeCompte, type EtatSysteme, vies } from "./types";

const JOUR = new Intl.DateTimeFormat("fr", { day: "numeric", month: "short", timeZone: "UTC" });
/** Au-delà, un disque ou la mémoire demande une action. */
const PLEIN = 0.9;

/** Ce qui demande une action, déduit de l'état. Vide : rien à faire. */
function relever(e: EtatSysteme): { grave: boolean; texte: string; vers?: string }[] {
  const points: { grave: boolean; texte: string; vers?: string }[] = Object.values(e.pannes).map((texte) => ({
    grave: true, texte,
  }));
  if (e.registre?.alerte)
    points.push({
      grave: true,
      texte: "Au démarrage, le registre ne correspondait pas aux scellés. Suspendez les dépôts et demandez un contrôle à un gardien ou à un auditeur.",
    });
  const muets = e.moteurs?.filter((m) => m.vie === "muet") ?? [];
  if (muets.length)
    points.push({
      grave: true,
      texte: `${muets.map((m) => nommerOutil(m.outil)).join(", ")} : aucun signe de vie. Sur le serveur : sudo docker compose up -d`,
    });
  for (const d of e.disques)
    if (d.total && d.libre !== null && 1 - d.libre / d.total > PLEIN)
      points.push({ grave: true, texte: `Disque presque plein (${d.contenu.join(", ")}) : ${formaterTaille(d.libre)} libres.` });
  const { memoire_totale, memoire_disponible } = e.machine;
  if (1 - memoire_disponible / memoire_totale > PLEIN)
    points.push({ grave: false, texte: `Mémoire du serveur presque pleine : ${formaterTaille(memoire_disponible)} disponibles.` });
  if (e.comptes) {
    if (e.comptes.echecs_24h >= 10)
      points.push({
        grave: false,
        texte: `${accorder(e.comptes.echecs_24h, "échec")} de connexion en 24 h. Vérifiez les adresses ci-dessous.`,
      });
    if (e.comptes.sans_role)
      points.push({
        grave: false, vers: "#comptes",
        texte: `${accorder(e.comptes.sans_role, "compte actif", "comptes actifs")} sans aucun rôle.`,
      });
    if (e.comptes.par_role.administrateur === 1)
      points.push({
        grave: false, vers: "#nouveau-compte",
        texte: "Vous êtes le seul administrateur. En cas d'oubli, seul le serveur pourra rouvrir votre compte.",
      });
  }
  return points;
}

/** Entrées du registre par jour. Une seule mesure : une teinte, et le nombre au survol. */
function Jours({ jours }: { jours: { jour: string; nombre: number }[] }) {
  const [vue, setVue] = useState<number>();
  const haut = Math.max(1, ...jours.map((j) => j.nombre));
  const nommer = (j: string) => JOUR.format(new Date(`${j}T00:00:00Z`));
  const choisi = vue === undefined ? undefined : jours[vue];
  return (
    <div className="jours" onPointerLeave={() => setVue(undefined)}>
      {choisi && vue !== undefined && (
        <div className="bulle" style={{ left: `${Math.min(88, Math.max(12, ((vue + 0.5) / jours.length) * 100))}%` }}>
          <strong>{nommer(choisi.jour)}</strong> : {accorder(choisi.nombre, "entrée")}
        </div>
      )}
      <svg viewBox={`0 0 ${jours.length * 10} 100`} preserveAspectRatio="none" role="group" aria-label="Entrées au journal par jour">
        {jours.map((j, i) => {
          const h = j.nombre ? Math.max(2, (j.nombre / haut) * 92) : 0;
          return (
            <g
              key={j.jour}
              tabIndex={0}
              role="img"
              aria-label={`${nommer(j.jour)} : ${accorder(j.nombre, "entrée")}`}
              onPointerEnter={() => setVue(i)}
              onFocus={() => setVue(i)}
              onBlur={() => setVue(undefined)}
            >
              <rect className="cible" x={i * 10} y={0} width={10} height={100} />
              <rect className="barre" x={i * 10 + 2} y={100 - h} width={6} height={h} />
            </g>
          );
        })}
        <line x1={0} x2={jours.length * 10} y1={100} y2={100} />
      </svg>
      <div className="axe">
        <small>{jours[0] && nommer(jours[0].jour)}</small>
        <small>au plus {accorder(haut, "entrée")} en un jour</small>
        <small>aujourd'hui</small>
      </div>
    </div>
  );
}

/** `passagere` : une mesure qui peut monter à 100 % sans que rien n'aille mal, comme le processeur. */
function Jauge({ nom, part, detail, passagere }: { nom: string; part: number; detail: string; passagere?: boolean }) {
  const pour = Math.round(part * 100);
  return (
    <li>
      <div>
        <strong>{nom}</strong>
        <span>{pour} %</span>
      </div>
      <div
        className={part > PLEIN && !passagere ? "jauge pleine" : "jauge"}
        role="meter"
        aria-label={nom}
        aria-valuenow={pour}
        aria-valuemin={0}
        aria-valuemax={100}
      >
        <span style={{ width: `${pour}%` }} />
      </div>
      <small>{detail}</small>
    </li>
  );
}

export function Tableau() {
  const { donnees: e, erreur } = useLecture<EtatSysteme>("/administration/etat", 15_000);
  const { donnees: entrees } = useLecture<EntreeCompte[]>("/journal-des-comptes", 60_000);
  if (!e) return <><h1>Tableau de bord</h1><Erreur message={erreur} />{!erreur && <p className="vide">Relevé de l'état du système…</p>}</>;
  const points = relever(e);
  const attente = e.moteurs?.reduce((n, m) => n + m.en_attente, 0) ?? 0;
  const actives = e.moteurs?.reduce((n, m) => n + m.en_cours, 0) ?? 0;
  const { memoire_totale, memoire_disponible, charge, coeurs } = e.machine;
  return (
    <>
      <div className="titre">
        <h1>Tableau de bord</h1>
        <Pastille ton={erreur ? "incident" : "calme"} icone={erreur ? CircleAlert : Check}>
          {erreur ? "Relevé interrompu depuis " : "Relevé il y a "}
          <Depuis instant={e.releve_le} />
        </Pastille>
      </div>
      <Erreur message={erreur} />
      <div className="tuiles">
        {e.comptes && (
          <>
            <Tuile
              libelle="Comptes actifs"
              valeur={e.comptes.actifs}
              detail={e.comptes.desactives ? accorder(e.comptes.desactives, "désactivé") : undefined}
              vers="#comptes"
            />
            <Tuile libelle="Sessions ouvertes" valeur={e.comptes.sessions} vers="#sessions" />
            <Tuile
              libelle="Échecs de connexion"
              valeur={e.comptes.echecs_24h}
              detail="depuis 24 heures"
              ton={e.comptes.echecs_24h >= 10 ? "incident" : undefined}
            />
          </>
        )}
        {e.moteurs && (
          <Tuile
            libelle="Analyses en cours"
            valeur={actives}
            detail={attente ? `${attente} en attente` : "aucune en attente"}
            ton={actives ? "vif" : undefined}
          />
        )}
        {e.registre && (
          <Tuile
            libelle={e.registre.preuves > 1 ? "Preuves au coffre" : "Preuve au coffre"}
            valeur={e.registre.preuves}
            detail={`${formaterTaille(e.registre.octets)}, ${accorder(e.registre.ouvertes, "affaire ouverte", "affaires ouvertes")}`}
          />
        )}
      </div>
      <section className="panneau surveiller" aria-label="À surveiller">
        <header>
          <h2>À surveiller</h2>
        </header>
        <div className="corps">
        {points.length === 0 ? (
          <Pastille ton="succes" icone={Check}>
            Tout fonctionne, rien ne demande d'action
          </Pastille>
        ) : (
          <ul>
            {points.map((p) => (
              <li key={p.texte} className={p.grave ? "" : "attention"}>
                <Icone de={p.grave ? CircleAlert : TriangleAlert} />
                <span>
                  {p.texte} {p.vers && <a href={p.vers}>{p.vers === "#comptes" ? "Voir les comptes" : "En créer un second"}</a>}
                </span>
              </li>
            ))}
          </ul>
        )}
        </div>
      </section>
      <div className="grille">
        <div className="pile">
          {e.registre && (
            <Panneau titre="Activité du registre" action={<small>{accorder(e.registre.entrees, "entrée")} au journal</small>}>
              <Jours jours={e.registre.activite} />
            </Panneau>
          )}
          {e.moteurs && (
            <Panneau titre="Moteurs d'analyse" nu>
              <div className="defilement serre" tabIndex={0} role="region" aria-label="État des moteurs">
                <table>
                  <thead>
                    <tr>
                      <th scope="col">Moteur, dernière fin</th>
                      <th scope="col">État</th>
                      <th scope="col" className="nombre">Attente</th>
                      <th scope="col" className="nombre">Réussies</th>
                      <th scope="col" className="nombre">Échecs</th>
                    </tr>
                  </thead>
                  <tbody>
                    {e.moteurs.map((m) => (
                      <tr key={m.outil}>
                        <td>
                          {nommerOutil(m.outil)}
                          {m.derniere_fin && <small className="lignes">{formaterDate(m.derniere_fin)}</small>}
                        </td>
                        <td>
                          <Pastille
                            ton={vies[m.vie][1]}
                            icone={m.vie === "pret" ? Check : m.vie === "muet" ? CircleAlert : undefined}
                          >
                            {vies[m.vie][0]}
                          </Pastille>
                        </td>
                        <td className="nombre">{m.en_attente}</td>
                        <td className="nombre">{m.terminees}</td>
                        <td className="nombre">{m.echouees}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </Panneau>
          )}
          <Panneau titre="Dernières actions" action={<a href="#journal">Tout le journal</a>}>
            {entrees?.length ? (
              <Entrees entrees={entrees.slice(0, 5)} courte />
            ) : (
              <p className="aide">Aucune action sur les comptes.</p>
            )}
          </Panneau>
        </div>
        <div className="pile">
          <Panneau titre="Serveur">
            <ul className="jauges">
              <Jauge
                nom="Mémoire"
                part={1 - memoire_disponible / memoire_totale}
                detail={`${formaterTaille(memoire_disponible)} disponibles sur ${formaterTaille(memoire_totale)}`}
              />
              <Jauge
                nom="Processeur"
                passagere
                part={Math.min(1, charge / coeurs)}
                detail={`charge moyenne ${charge.toLocaleString("fr")} pour ${accorder(coeurs, "cœur")}, sur une minute`}
              />
              {e.disques.map((d) =>
                d.total && d.libre !== null ? (
                  <Jauge
                    key={d.contenu.join()}
                    nom="Disque"
                    part={1 - d.libre / d.total}
                    detail={`${formaterTaille(d.libre)} libres. ${d.contenu.join(", ")}`}
                  />
                ) : (
                  <li key={d.contenu.join()} className="erreur">{d.contenu.join(", ")} : dossier introuvable.</li>
                ),
              )}
            </ul>
            {e.registre?.dernier_scelle && (
              <p className="aide pied">Dernier scellé : {formaterDate(e.registre.dernier_scelle)}</p>
            )}
          </Panneau>
          {!!e.comptes?.derniers_echecs.length && (
            <Panneau titre="Derniers échecs de connexion">
              <ul className="passages">
                {e.comptes.derniers_echecs.map((c) => (
                  <li key={c.date_utc + c.identifiant}>
                    <span>{c.identifiant ?? "Identifiant non donné"}</span>
                    <small>{formaterDate(c.date_utc)}, depuis {c.adresse}</small>
                  </li>
                ))}
              </ul>
            </Panneau>
          )}
        </div>
      </div>
    </>
  );
}
