import { type ReactNode, useEffect, useState } from "react";
import { adresse, ChangementFichier, ClefUsb, CompteWindows, Demarrage, Echange, Evenement, FichierDisque, gravite, instant, Navigateur, nommerOutil, outils, Pages, Programme, RequeteWeb, Saisie, Service, TachePlanifiee, TelechargementWeb, texte, Trace, VisiteWeb } from "./Analyses";
import { Bande } from "./Bande";
import { Erreur } from "./composants";
import { formaterAvance, lireInstant } from "./format";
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
  const noms = new Map(preuves.map((p) => [p.id, p.nom]));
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

  const { recherche, outil } = filtres;
  const demandes = Object.entries({ recherche, outil, debut, fin, incident: incident && "true" });
  return (
    <section aria-label="Chronologie de l'affaire">
      {!invalide && (
        <Bande
          affaire={affaire}
          filtres={Object.fromEntries(demandes.filter((d): d is [string, string] => !!d[1]))}
          version={decalees.map((p) => p.avance_s).join()}
          choisir={(debut, fin) => {
            setFiltres({ ...filtres, debut, fin });
            setPage(0);
          }}
        />
      )}
      <div className="filtres dates">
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
        <label>
          <input
            type="checkbox"
            checked={incident}
            onChange={(e) => {
              setIncident(e.target.checked);
              setPage(0);
            }}
          />{" "}
          Seulement l'incident : les liens confirmés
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
      <p id="format-date" className={invalide ? "erreur" : "aide"}>
        {inversees
          ? "La date de fin précède la date de début."
          : "Dates en UTC : jj/mm/aaaa, puis l'heure si besoin. Exemple : 11/09/2020 12:10."}
      </p>
      <Erreur message={erreur} />
      {vue && vue.total === 0 && (
        <p className="vide">
          {actifs
            ? incident
              ? "Aucun constat avec ces filtres. Confirmez d'abord des liens dans l'onglet Liens."
              : "Aucun résultat avec ces filtres."
            : "Rien à dater pour l'instant. Analysez une capture de mémoire, des journaux, une capture réseau ou un disque depuis l'onglet Preuves."}
        </p>
      )}
      {vue && vue.total > 0 && (
        <>
          <p className="aide">
            Du {instant(vue.premier)} au {instant(vue.dernier)}. Ces dates viennent
            des machines analysées : leur horloge a pu être fausse ou modifiée.
          </p>
          {decalees.length > 0 && (
            <p className="aide">
              Dates corrigées d'après l'horloge déclarée :{" "}
              {decalees.map((p) => `${p.nom} (${formaterAvance(p.avance_s)})`).join(", ")}. L'heure
              d'origine reste indiquée sous chaque date corrigée.
            </p>
          )}
          <div className="defilement" tabIndex={0} role="region" aria-label="Tableau chronologique">
            <table>
              <thead>
                <tr>
                  <th scope="col">Date</th>
                  <th scope="col">Constat</th>
                  <th scope="col">Source</th>
                </tr>
              </thead>
              <tbody>
                {vue.constats.map((c) => (
                  <tr key={`${c.analyse_id}-${c.numero}`}>
                    <td>
                      {instant(c.date)}
                      {c.date !== c.date_origine && (
                        <small>Heure d'origine : {instant(c.date_origine)}</small>
                      )}
                    </td>
                    <td className="texte">{decrire(c)}</td>
                    <td className="texte">
                      {noms.get(c.preuve_id)}
                      <small>
                        {nommerOutil(c.outil)}, constat {c.numero}
                      </small>
                      <Citer constat={c} />
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          <Pages {...vue} page={page} aller={setPage} />
        </>
      )}
    </section>
  );
}

const Trajet = ({ donnees: d }: { donnees: ConstatDate["donnees"] }) => (
  <small>
    {adresse(d.origine, d.port_origine)} vers {adresse(d.destination, d.port_destination)}
  </small>
);

export function decrire({ type, type_date, donnees: d }: ConstatDate): ReactNode {
  switch (type) {
    case "alerte":
      return (
        <>
          <span className={`gravite ${texte(d.gravite)}`}>Alerte {gravite(d.gravite).toLowerCase()}</span>{" "}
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
          Processus démarré : {texte(d.nom)} ({texte(d.pid)})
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
          {type_date === "creation" ? "Fichier créé" : "Fichier modifié"}
          <FichierDisque donnees={d} />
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
          Tâche planifiée créée : <TachePlanifiee donnees={d} />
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
          {type_date === "execution"
            ? "Dernier lancement connu"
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
          Démarrage automatique ajouté ou changé : <Demarrage donnees={d} />
        </>
      );
    case "service_windows":
      return (
        <>
          Service ajouté ou changé : <Service donnees={d} />
        </>
      );
    case "compte_windows":
      return (
        <>
          Compte Windows créé ou renommé : <CompteWindows donnees={d} />
        </>
      );
    case "peripherique_usb":
      return (
        <>
          Clé USB branchée : <ClefUsb donnees={d} />
        </>
      );
    case "saisie_windows":
      return (
        <>
          Dernière saisie de {texte(d.utilisateur)} : <Saisie donnees={d} />
        </>
      );
    case "reglage_windows":
      return texte(d.nom);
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
      return <code>{JSON.stringify(d)}</code>;
  }
}
