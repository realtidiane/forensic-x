import { CalendarRange } from "lucide-react";
import { type ReactNode, useEffect, useState } from "react";
import { adresse, ChangementFichier, ClefUsb, CompteWindows, Demarrage, Echange, Evenement, FichierDisque, Formatage, choisirLigne, instant, Navigateur, nommerOutil, nommerType, outils, Pages, Programme, RequeteWeb, Resume, Saisie, Service, TachePlanifiee, TelechargementWeb, texte, Trace, VisiteWeb } from "./Analyses";
import { Bande } from "./Bande";
import { Attente, Erreur, Gravite, Icone, Titre } from "./composants";
import { DetailConstat } from "./DetailConstat";
import { decrireDocument } from "./Documents";
import { ecrireInstant, formaterAvance, lireInstant } from "./format";
import { Citer } from "./Rapport";
import { appeler, type ConstatDate, type Preuve } from "./service";

interface Reponse {
  total: number;
  par_page: number;
  premier: string | null;
  dernier: string | null;
  constats: ConstatDate[];
}

/** Tous les constats datés de l'affaire, toutes preuves et tous outils confondus. */
export function Chronologie({ affaire, preuves }: { affaire: string; preuves: Preuve[] }) {
  const [filtres, setFiltres] = useState({ recherche: "", outil: "", debut: "", fin: "" });
  const [incident, setIncident] = useState(false);
  const [page, setPage] = useState(0);
  const [vue, setVue] = useState<Reponse>();
  const [erreur, setErreur] = useState<string>();
  const decalees = preuves.filter((p) => p.avance_s !== 0);
  const debut = lireInstant(filtres.debut);
  const fin = lireInstant(filtres.fin, true);
  const fausses = (["debut", "fin"] as const).filter(
    (champ) => filtres[champ].trim() && !{ debut, fin }[champ],
  );
  const inversees = !!debut && !!fin && debut >= fin;
  const invalide = fausses.length > 0 || inversees;
  const actifs = incident || Object.values(filtres).some(Boolean);

  const filtrer = (champ: keyof typeof filtres) => (e: { target: { value: string } }) => {
    setFiltres({ ...filtres, [champ]: e.target.value });
    setPage(0);
  };

  useEffect(() => {
    // Une date en cours de frappe ne change pas encore le tableau.
    if (invalide) return;
    let actuel = true;
    const minuterie = setTimeout(() => {
      const demande = new URLSearchParams({ affaire, page: String(page) });
      const { recherche, outil } = filtres;
      for (const [cle, valeur] of Object.entries({
        recherche,
        outil,
        debut,
        fin,
      }))
        if (valeur) demande.set(cle, valeur);
      if (incident) demande.set("incident", "true");
      appeler<Reponse>("GET", `/chronologie?${demande}`).then(
        (r) => actuel && (setVue(r), setErreur(undefined)),
        (e: Error) => actuel && setErreur(e.message),
      );
    }, 300);
    return () => {
      actuel = false;
      clearTimeout(minuterie);
    };
  }, [affaire, filtres.recherche, filtres.outil, debut, fin, invalide, incident, page]);

  /** Tout ce qui s'est passé cinq minutes avant et après un constat, quelle que soit la source. */
  const entourer = (date: string) => {
    const autour = (minutes: number) => ecrireInstant(new Date(Date.parse(date) + minutes * 60_000));
    setFiltres({ recherche: "", outil: "", debut: autour(-5), fin: autour(5) });
    setIncident(false);
    setPage(0);
  };

  const { recherche, outil } = filtres;
  const demandes = Object.entries({ recherche, outil, debut, fin, incident: incident && "true" });
  return (
    <section aria-label="Chronologie de l'affaire">
      <Titre
        nom="Chronologie"
        actions={
          <div role="group" aria-label="Constats montrés" className="segments">
            {[false, true].map((seul) => (
              <button
                key={String(seul)}
                aria-pressed={incident === seul}
                title={seul ? "Les constats des liens confirmés" : undefined}
                onClick={() => {
                  setIncident(seul);
                  setPage(0);
                }}
              >
                {seul ? "Incident confirmé" : "Tout"}
              </button>
            ))}
          </div>
        }
      >
        {vue && vue.total > 0
          ? `${vue.total.toLocaleString("fr")} ${vue.total > 1 ? "constats datés" : "constat daté"}, du ${instant(vue.premier)} au ${instant(vue.dernier)} UTC. Ces dates viennent des machines analysées : leur horloge a pu être fausse ou modifiée.`
          : "Tous les constats datés de l'affaire, toutes sources confondues."}
      </Titre>
      {!invalide && (
        <div className="panneau">
        <div className="corps">
        <Bande
          affaire={affaire}
          filtres={Object.fromEntries(demandes.filter((d): d is [string, string] => !!d[1]))}
          version={decalees.map((p) => p.avance_s).join()}
          choisir={(debut, fin) => {
            setFiltres({ ...filtres, debut, fin });
            setPage(0);
          }}
        />
        </div>
        </div>
      )}
      <div className="filtres" style={{ marginTop: "1rem" }}>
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
              onChange={filtrer(champ)}
            />
          </label>
        ))}
        <label>
          Source{" "}
          <select value={filtres.outil} onChange={filtrer("outil")}>
            <option value="">Toutes</option>
            {Object.entries(outils).map(([code, nom]) => (
              <option key={code} value={code}>
                {nom}
              </option>
            ))}
          </select>
        </label>
        <label>
          Chercher{" "}
          <input type="search" value={filtres.recherche} onChange={filtrer("recherche")} />
        </label>
        {actifs && (
          <button
            className="discret"
            onClick={() => {
              setFiltres({ recherche: "", outil: "", debut: "", fin: "" });
              setIncident(false);
              setPage(0);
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
      {!vue && !erreur && <Attente />}
      {vue && vue.total === 0 && (
        <p className="vide">
          {actifs
            ? incident
              ? "Aucun constat avec ces filtres. Confirmez d'abord des liens dans l'écran Liens."
              : "Aucun résultat avec ces filtres."
            : "Rien à dater pour l'instant. Analysez une capture de mémoire, des journaux, une capture réseau ou un disque depuis l'écran Preuves."}
        </p>
      )}
      {vue && vue.total > 0 && (
        <>
          {decalees.length > 0 && (
            <p className="lecture">
              Dates corrigées d'après l'horloge déclarée :{" "}
              {decalees.map((p) => `${p.nom} (${formaterAvance(p.avance_s)})`).join(", ")}. L'heure
              d'origine reste indiquée sous chaque date corrigée.
            </p>
          )}
          <TableauConstats constats={vue.constats} preuves={preuves} nom="Tableau chronologique" entourer={entourer} />
          <Pages {...vue} page={page} aller={setPage} />
        </>
      )}
    </section>
  );
}

/** Des constats de plusieurs analyses, et le détail de celui qu'on choisit. */
export function TableauConstats(props: {
  constats: ConstatDate[];
  preuves: Preuve[];
  nom: string;
  avecType?: boolean;
  entourer?: (date: string) => void;
}) {
  const { constats, avecType, entourer } = props;
  const [choisi, setLu] = useState<ConstatDate>();
  // Le détail d'un constat qui n'est plus dans le tableau tromperait.
  const lu = choisi && constats.includes(choisi) ? choisi : undefined;
  const noms = new Map(props.preuves.map((p) => [p.id, p.nom]));
  return (
    <div className={lu ? "avec-detail ouvert" : "avec-detail"}>
      <div className="defilement" tabIndex={0} role="region" aria-label={props.nom}>
        <table>
          <thead>
            <tr>
              <th scope="col">Date</th>
              {avecType && <th scope="col">Résultat</th>}
              <th scope="col">Gravité</th>
              <th scope="col">Constat</th>
              <th scope="col">Source</th>
              <th scope="col">
                <span className="cache">Citer dans le rapport</span>
              </th>
            </tr>
          </thead>
          <tbody>
            {constats.map((c) => (
              <tr
                key={`${c.analyse_id}-${c.numero}`}
                className={c === lu ? "choisissable choisie" : "choisissable"}
                onClick={(e) => choisirLigne(e, () => setLu(c))}
              >
                <td>
                  <button
                    className="nu heure"
                    aria-label={`${instant(c.date) || "Sans date"}, voir le constat ${c.numero}`}
                    onClick={() => setLu(c)}
                  >
                    {instant(c.date) || "Sans date"}
                  </button>
                  {c.date !== c.date_origine && <small>Heure d'origine : {instant(c.date_origine)}</small>}
                </td>
                {avecType && <td>{nommerType(c.type)}</td>}
                <td>{c.type === "alerte" && <Gravite code={texte(c.donnees.gravite)} />}</td>
                <td className="texte">{decrire(c, true)}</td>
                <td className="texte">
                  {noms.get(c.preuve_id)}
                  <small>
                    {nommerOutil(c.outil)}, constat {c.numero}
                  </small>
                </td>
                <td>
                  <Citer constat={c} />
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      {lu && (
        <DetailConstat constat={lu} preuve={noms.get(lu.preuve_id) ?? ""} fermer={() => setLu(undefined)}>
          {entourer && lu.date && (
            <button className="citer" onClick={() => entourer(lu.date ?? "")}>
              <Icone de={CalendarRange} />
              5 minutes autour
            </button>
          )}
        </DetailConstat>
      )}
    </div>
  );
}

const Trajet = ({ donnees: d }: { donnees: ConstatDate["donnees"] }) =>
  d.origine || d.destination ? (
    <small>
      {adresse(d.origine, d.port_origine)} vers {adresse(d.destination, d.port_destination)}
    </small>
  ) : null;

/** `sansGravite` : le tableau a déjà une colonne pour elle.
 * Sans date, rien ne dit que la chose a été créée, lancée ou changée : le texte ne l'affirme pas. */
export function decrire(c: ConstatDate, sansGravite = false): ReactNode {
  const { type, type_date, donnees: d } = c;
  const datee = !!c.date;
  switch (type) {
    case "alerte":
      return (
        <>
          {!sansGravite && <Gravite code={texte(d.gravite)} alerte />}{" "}
          {texte(d.regle)}
          {d.origine ? (
            <Trajet donnees={d} />
          ) : (
            <small>
              {texte(d.ordinateur)}, {texte(d.canal)}, événement {texte(d.evenement)}
            </small>
          )}
        </>
      );
    case "processus":
      return (
        <>
          {datee ? "Processus démarré" : "Processus"} : {texte(d.nom)} ({texte(d.pid)})
          <code>{texte(d.ligne_de_commande)}</code>
        </>
      );
    case "connexion":
      return (
        <>
          Connexion {texte(d.protocole)} de {texte(d.processus)} ({texte(d.pid)})
          <small>
            {adresse(d.adresse_locale, d.port_local)} vers{" "}
            {adresse(d.adresse_distante, d.port_distant)}
          </small>
        </>
      );
    case "evenement":
      return (
        <>
          <Evenement donnees={d} />
          <small>
            {texte(d.ordinateur)}
            {type_date === "ecriture" && ". Date d'écriture, différente de la date de l'événement"}
          </small>
        </>
      );
    case "fichier_disque":
    case "modification_fichier":
      return (
        <>
          {datee && (type_date === "creation" ? "Fichier créé" : "Fichier modifié")}
          <FichierDisque donnees={d} />
        </>
      );
    case "partition":
      return (
        <>
          {datee ? "Volume formaté" : "Partition"} : {texte(d.nom) || texte(d.description)}
          <Formatage donnees={d} />
        </>
      );
    case "changement_fichier":
      return (
        <>
          <ChangementFichier type={type_date} donnees={d} />
          <small>{texte(d.dossier) || "Dossier disparu"}</small>
        </>
      );
    case "tache_planifiee":
      return (
        <>
          {datee ? "Tâche planifiée créée" : "Tâche planifiée"} : <TachePlanifiee donnees={d} />
        </>
      );
    case "visite_web":
    case "telechargement_web":
      return (
        <>
          {type === "visite_web" ? "Page visitée" : "Téléchargement"}{" "}
          {type === "visite_web" ? <VisiteWeb donnees={d} /> : <TelechargementWeb donnees={d} />}
          <Navigateur donnees={d} />
        </>
      );
    case "execution_programme":
      return (
        <>
          {!datee
            ? "Programme connu de Windows"
            : type_date === "execution"
            ? "Lancement noté par Windows"
            : type_date === "modification"
              ? "Programme modifié, connu de Windows"
              : "Programme noté à l'inventaire de Windows"}{" "}
          <Programme donnees={d} />
          <Trace donnees={d} />
        </>
      );
    case "demarrage_automatique":
      return (
        <>
          {datee ? "Démarrage automatique ajouté ou changé" : "Démarrage automatique"} : <Demarrage donnees={d} />
        </>
      );
    case "service_windows":
      return (
        <>
          {datee ? "Service ajouté ou changé" : "Service"} : <Service donnees={d} />
        </>
      );
    case "compte_windows":
      return (
        <>
          {datee ? "Compte Windows créé ou renommé" : "Compte Windows"} : <CompteWindows donnees={d} />
        </>
      );
    case "peripherique_usb":
      return (
        <>
          {datee ? "Clé USB branchée" : "Clé USB connue de Windows"} : <ClefUsb donnees={d} />
        </>
      );
    case "saisie_windows":
      return (
        <>
          {datee ? "Dernière saisie" : "Saisie"} de {texte(d.utilisateur)} : <Saisie donnees={d} />
        </>
      );
    case "courriel":
    case "document":
    case "message":
    case "appel":
    case "contact":
    case "fichier_ouvert":
    case "corbeille":
    case "fichier_en_ligne":
    case "fichier_indexe":
    case "document_extrait":
    case "programme_installe":
      return decrireDocument(type, type_date, d);
    case "reglage_windows":
      return <Resume constat={c} type={type} />;
    case "requete_web":
      return (
        <>
          Requête reçue par un serveur web : <RequeteWeb donnees={d} />
        </>
      );
    case "echange_web":
    case "nom_demande":
    case "session_tls":
    case "certificat":
    case "fichier":
    case "echange":
    case "flux":
      return (
        <>
          <Echange type={type} donnees={d} />
          {type !== "certificat" && <Trajet donnees={d} />}
        </>
      );
    default:
      return <Resume constat={c} type={type} />;
  }
}
