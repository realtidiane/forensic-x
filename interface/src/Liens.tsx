import { useCallback, useEffect, useState } from "react";
import { instant, nommerOutil, Pages } from "./Analyses";
import { decrire } from "./Chronologie";
import { CarteDesLiens } from "./CarteDesLiens";
import { Attente, Erreur, Titre } from "./composants";
import { formaterDate } from "./format";
import { Citer } from "./Rapport";
import { appeler, type ConstatDate, type Decision, type GenreLien, type Lien, type Preuve } from "./service";

export const genres: Record<GenreLien, { nom: string; regle: string }> = {
  adresse: { nom: "Adresse IP", regle: "La même adresse IP est dans plusieurs preuves." },
  domaine: { nom: "Domaine", regle: "Le même nom de domaine est dans plusieurs preuves." },
  programme: { nom: "Programme", regle: "Un fichier du même nom est dans plusieurs preuves." },
  empreinte: { nom: "Empreinte de fichier", regle: "Le même contenu de fichier est dans plusieurs preuves." },
  compte: { nom: "Compte", regle: "Le même nom de compte est dans plusieurs preuves." },
  machine: { nom: "Machine", regle: "Le même nom de machine est dans plusieurs preuves." },
};

export const appuis: Record<string, string> = {
  meme_connexion: "La même connexion, ports compris, est dans deux preuves",
  alerte: "Cité par une alerte critique ou élevée",
  internet: "Relié à une adresse d'Internet",
  attaque_web: "Une de ses requêtes à un serveur web ressemble à une attaque",
  examine: "Examiné comme programme suspect, ou cité par un programme examiné",
  texte_cache: "Caché dans un programme, qui le déchiffre ou le construit",
  telechargement: "Téléchargé, ou reçu par le réseau",
  injection: "Son processus contient un programme injecté",
  dossier_inhabituel: "Rangé dans un dossier inhabituel pour un programme",
  demarrage: "Lancé par un service, une tâche ou un démarrage automatique",
  efface: "Effacé du disque",
  document: "Document ou image d'une personne, hors des dossiers de Windows",
  deguise: "Son nom cache son vrai contenu",
  transmis: "Joint à un courriel, ou rangé dans un stockage en ligne",
  identifiee: "Nommé par la machine elle-même ou par ses échanges",
};

export const contraires: Record<string, (jours: number) => string> = {
  sans_date: () => "Les dates ne permettent pas de comparer les preuves.",
  eloignees: (jours) =>
    `Les preuves sont éloignées dans le temps : au moins ${jours.toLocaleString("fr")} ${jours > 1 ? "jours" : "jour"}.`,
  meme_origine: () => "Ces preuves viennent toutes du même disque : elles ne se confirment pas.",
  nommee: () => "La capture montre un site joint par son nom, de façon ordinaire.",
  adresse_privee: () => "Adresse privée : deux réseaux différents peuvent l'utiliser.",
  nom_seul: () => "Seul le nom est commun : deux programmes différents peuvent le porter.",
  nom_coupe: () => "La mémoire ne garde que les 14 premiers caractères du nom : la fin est déduite des autres preuves.",
  compte_courant: () => "Nom de compte très courant : ce peut être deux personnes.",
};

const decisions: Record<Decision, string> = { confirme: "Lien confirmé", rejete: "Lien rejeté" };

interface Reponse {
  a_relever: number;
  proposes: number;
  communs: number;
  confirmes: number;
  total: number;
  par_page: number;
  liens: Lien[];
}

const nombre = (n: number) => n.toLocaleString("fr");
const pluriel = (n: number, mot: string) => `${nombre(n)} ${mot}${n > 1 ? "s" : ""}`;

const ancre = (lien: Lien) => `lien-${lien.genre}-${lien.valeur}`;

/** Ce que plusieurs preuves de l'affaire ont en commun. Le journal change `version` à chaque avis. */
export function Liens(props: {
  affaire: string;
  preuves: Preuve[];
  version: unknown;
  /** Combien de preuves ont des résultats à comparer. */
  analysees: number;
  donner?: (lien: Lien, decision: Decision) => void;
}) {
  const { affaire, preuves, version } = props;
  const [filtres, setFiltres] = useState({ genre: "", avis: "", recherche: "", tous: false });
  const [page, setPage] = useState(0);
  const [vue, setVue] = useState<Reponse>();
  const [erreur, setErreur] = useState<string>();
  const noms = new Map(preuves.map((p) => [p.id, p.nom]));

  const charger = useCallback(async () => {
    const demande = new URLSearchParams({ affaire, page: String(page) });
    for (const [cle, valeur] of Object.entries(filtres)) if (valeur) demande.set(cle, String(valeur));
    return appeler<Reponse>("GET", `/liens?${demande}`);
  }, [affaire, page, filtres]);

  const relecture = !!vue?.a_relever;
  useEffect(() => {
    let actuel = true;
    const lire = () =>
      charger().then(
        (r) => actuel && (setVue(r), setErreur(undefined)),
        (e: Error) => actuel && setErreur(e.message),
      );
    const minuterie = setTimeout(lire, 200);
    const suivi = relecture ? setInterval(lire, 4000) : undefined;
    return () => {
      actuel = false;
      clearTimeout(minuterie);
      clearInterval(suivi);
    };
  }, [charger, version, relecture]);

  const filtrer = (suite: Partial<typeof filtres>) => {
    setFiltres({ ...filtres, ...suite });
    setPage(0);
  };

  return (
    <section aria-label="Liens entre les preuves">
      <Titre nom="Liens">
        Un lien rapproche des preuves différentes par un élément commun. C'est un indice, pas une
        conclusion&nbsp;: confirmez-le ou rejetez-le après avoir lu ses constats. Les liens confirmés
        forment la chronologie de l'incident.
      </Titre>
      <div className="filtres">
        <label>
          Élément{" "}
          <select value={filtres.genre} onChange={(e) => filtrer({ genre: e.target.value })}>
            <option value="">Tous</option>
            {Object.entries(genres).map(([code, { nom }]) => (
              <option key={code} value={code}>
                {nom}
              </option>
            ))}
          </select>
        </label>
        <label>
          Avis{" "}
          <select value={filtres.avis} onChange={(e) => filtrer({ avis: e.target.value })}>
            <option value="">Tous</option>
            <option value="aucun">Sans avis</option>
            <option value="confirme">Confirmés</option>
            <option value="rejete">Rejetés</option>
          </select>
        </label>
        <label>
          Chercher{" "}
          <input
            type="search"
            value={filtres.recherche}
            onChange={(e) => filtrer({ recherche: e.target.value })}
          />
        </label>
        <label>
          <input
            type="checkbox"
            checked={filtres.tous}
            onChange={(e) => filtrer({ tous: e.target.checked })}
          />{" "}
          Montrer aussi les éléments communs trop banals pour un lien
        </label>
      </div>
      <Erreur message={erreur} />
      {!vue && !erreur && <Attente />}
      {relecture && (
        <p role="status">
          Relevé des éléments en cours : {pluriel(vue.a_relever, "analyse")} à lire. La liste se
          complète seule.
        </p>
      )}
      {vue && (
        <p className="aide" role="status">
          {pluriel(vue.proposes, "lien")} {vue.proposes > 1 ? "proposés" : "proposé"} sur{" "}
          {pluriel(vue.communs, "élément")} {vue.communs > 1 ? "communs" : "commun"},{" "}
          {nombre(vue.confirmes)} {vue.confirmes > 1 ? "confirmés" : "confirmé"}. Les plus appuyés
          sont en tête. Heures en UTC.
        </p>
      )}
      {vue && vue.total === 0 && !relecture && (
        <p className="vide">
          {vue.communs > 0
            ? "Aucun lien avec ces filtres."
            : props.analysees > 1
              ? `Aucun élément commun entre les ${nombre(props.analysees)} preuves analysées.`
              : "Il faut au moins deux preuves analysées dans l'affaire pour chercher des éléments communs."}
        </p>
      )}
      {vue && vue.liens.length > 0 && (
        <CarteDesLiens
          liens={vue.liens}
          noms={noms}
          genre={(g) => genres[g].nom}
          ouvrir={(lien) => {
            const fiche = document.getElementById(ancre(lien));
            fiche?.scrollIntoView({ block: "start" });
            fiche?.focus({ preventScroll: true });
          }}
        />
      )}
      <ul className="liens">
        {vue?.liens.map((lien) => (
          <FicheLien
            key={`${lien.genre} ${lien.valeur}`}
            affaire={affaire}
            lien={lien}
            noms={noms}
            donner={props.donner}
          />
        ))}
      </ul>
      {vue && vue.total > 0 && <Pages {...vue} page={page} aller={setPage} />}
    </section>
  );
}

function FicheLien(props: {
  affaire: string;
  lien: Lien;
  noms: Map<string, string>;
  donner?: (lien: Lien, decision: Decision) => void;
}) {
  const { lien, noms, donner } = props;
  const [ouvert, setOuvert] = useState(false);
  const { avis } = lien;
  return (
    <li id={ancre(lien)} tabIndex={-1} aria-label={`${genres[lien.genre].nom} ${lien.valeur}`}>
      <h2>
        <code>{lien.noms.join(", ") || lien.valeur}</code>
      </h2>
      {lien.noms.length > 0 && <code>{lien.valeur}</code>}
      <p>
        {genres[lien.genre].nom}. {genres[lien.genre].regle}
      </p>
      {avis && (
        <p className={avis.decision === "confirme" ? "succes" : "avis-rejete"}>
          <strong>{decisions[avis.decision]}</strong> par {avis.acteur.split(" (")[0]} le{" "}
          {formaterDate(avis.date_utc)} : {avis.motif}
          {avis.change && <span className="signal">Le lien a changé depuis cet avis. À relire.</span>}
        </p>
      )}
      <div className="balance">
        <div>
          <h3>Ce qui l'appuie</h3>
          <ul>
            {lien.appuis.map((a) => (
              <li key={a}>{appuis[a] ?? a}</li>
            ))}
            {lien.appuis.length === 0 && <li>Rien d'autre que l'élément commun</li>}
          </ul>
        </div>
        <div>
          <h3>Ce qui le fragilise</h3>
          <ul>
            {lien.contraires.map((c) => (
              <li key={c.code}>{contraires[c.code]?.(c.jours ?? 0) ?? c.code}</li>
            ))}
            {lien.contraires.length === 0 && <li>Rien de relevé</li>}
          </ul>
        </div>
      </div>
      <div className="defilement" tabIndex={0} role="region" aria-label={`Preuves du lien ${lien.valeur}`}>
        <table>
          <thead>
            <tr>
              <th scope="col">Preuve</th>
              <th scope="col">Outil</th>
              <th scope="col" className="nombre">
                Constats
              </th>
              <th scope="col">Du</th>
              <th scope="col">Au</th>
            </tr>
          </thead>
          <tbody>
            {lien.sources.map((s) => (
              <tr key={`${s.analyse_id} ${s.coupe}`}>
                <td className="texte">{noms.get(s.preuve_id)}</td>
                <td>{nommerOutil(s.outil)}</td>
                <td className="nombre">{nombre(s.nombre)}</td>
                <td>{instant(s.premiere)}</td>
                <td>{instant(s.derniere)}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      {ouvert && <ConstatsDuLien affaire={props.affaire} lien={lien} noms={noms} />}
      <div className="boutons">
        <button className="discret" aria-expanded={ouvert} onClick={() => setOuvert(!ouvert)}>
          {ouvert ? "Masquer les constats" : "Voir les constats"}
        </button>
        {donner &&
          (["confirme", "rejete"] as const)
            .filter((d) => d !== avis?.decision || avis.change)
            .map((d) => (
              <button key={d} className="discret" onClick={() => donner(lien, d)}>
                {d === "confirme" ? "Confirmer le lien" : "Rejeter le lien"}
              </button>
            ))}
      </div>
    </li>
  );
}

function ConstatsDuLien({ affaire, lien, noms }: { affaire: string; lien: Lien; noms: Map<string, string> }) {
  const [constats, setConstats] = useState<ConstatDate[]>();
  const [erreur, setErreur] = useState<string>();
  const { genre, valeur, sha256 } = lien;
  useEffect(() => {
    let actuel = true;
    appeler<ConstatDate[]>("GET", `/liens/constats?${new URLSearchParams({ affaire, genre, valeur })}`).then(
      (r) => actuel && setConstats(r),
      (e: Error) => actuel && setErreur(e.message),
    );
    return () => {
      actuel = false;
    };
  }, [affaire, genre, valeur, sha256]);
  const total = lien.sources.reduce((somme, s) => somme + s.nombre, 0);
  if (!constats) return <Erreur message={erreur} />;
  return (
    <>
      {total > constats.length && (
        <p className="aide">
          {pluriel(constats.length, "constat")} sur {nombre(total)} : au plus 50 par outil, ceux qui
          appuient le lien d'abord. Les autres se cherchent dans la chronologie.
        </p>
      )}
      <div className="defilement constats" tabIndex={0} role="region" aria-label={`Constats de ${valeur}`}>
        <table>
          <thead>
            <tr>
              <th scope="col">Date</th>
              <th scope="col">Constat</th>
              <th scope="col">Source</th>
            </tr>
          </thead>
          <tbody>
            {constats.map((c) => (
              <tr key={`${c.analyse_id}-${c.numero}`}>
                <td>{instant(c.date)}</td>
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
    </>
  );
}
