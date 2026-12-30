import {
  ArrowLeft, Bug, Database, type LucideIcon, Mail, MemoryStick, Network, ScrollText,
} from "lucide-react";
import { type MouseEvent, type ReactNode, useCallback, useEffect, useState } from "react";
import { FiltresAlertes, ReglesAlertes, type Tri, triVide } from "./Alertes";
import {
  Attente, Depuis, Empreinte, Erreur, EtatAnalyse, Etapes, Gravite, Icone, nommerEtat, Titre,
} from "./composants";
import { DetailConstat } from "./DetailConstat";
import { aidesDocuments, colonnesDocuments } from "./Documents";
import { formaterAvance, formaterDate, formaterTaille, instant, texte } from "./format";
import { Citer } from "./Rapport";
import {
  type Analyse, appeler, type Constat, type ConstatDate, type Preuve, type TypeConstat, type TypeReseau,
} from "./service";

export const outils: Record<string, string> = {
  volatility: "Volatility 3",
  hayabusa: "Hayabusa",
  plaso: "Plaso",
  sleuthkit: "The Sleuth Kit",
  suricata: "Suricata",
  web: "Journaux web",
  programme: "Examen de programme",
  extraction: "Extraction d'un fichier",
  documents: "Courriels et documents",
  zeek: "Zeek",
};
/** D'où vient ce que les moteurs lisent. Le menu d'une affaire range les résultats ainsi. */
export const sources = {
  memoire: { icone: MemoryStick, outils: ["volatility"] },
  disque: { icone: Database, outils: ["sleuthkit", "extraction"] },
  documents: { icone: Mail, outils: ["documents"] },
  reseau: { icone: Network, outils: ["suricata", "zeek"] },
  journaux: { icone: ScrollText, outils: ["hayabusa", "plaso", "web"] },
  programmes: { icone: Bug, outils: ["programme"] },
} satisfies Record<string, { icone: LucideIcon; outils: string[] }>;
export type Source = keyof typeof sources;

/** La dernière demande de chaque moteur pour chaque preuve : une analyse refaite remplace la première. */
export const dernieres = (analyses: Analyse[]) =>
  analyses.filter(
    (a) =>
      a.etat !== "annulee" &&
      analyses.find(
        (b) => b.preuve_id === a.preuve_id && b.outil === a.outil && b.etat !== "annulee",
      ) === a,
  );

export const nommerOutil = (code: string) => outils[code] ?? code;
/** Sans numéro tant que le moteur n'a pas donné sa version, ou s'il a été arrêté avant. */
export const nommerVersion = (code: string, version: unknown) =>
  [nommerOutil(code), version].filter(Boolean).join(" ");

/** Suit les analyses d'une affaire. Le reste du dossier reste utilisable si le noyau est arrêté. */
export function useAnalyses(affaire: string) {
  const [analyses, setAnalyses] = useState<Analyse[]>([]);
  const [erreur, setErreur] = useState<string>();
  /** La première lecture a répondu, même par une erreur. */
  const [lues, setLues] = useState(false);
  const charger = useCallback(async () => {
    try {
      setAnalyses(await appeler<Analyse[]>("GET", `/analyses?affaire=${affaire}`));
      setErreur(undefined);
    } catch (e) {
      setErreur((e as Error).message);
    }
    setLues(true);
  }, [affaire]);
  useEffect(() => void charger(), [charger]);

  const actives = analyses.some((a) => !a.finie_le);
  useEffect(() => {
    if (!actives) return;
    const minuterie = setInterval(() => void charger(), 3000);
    return () => clearInterval(minuterie);
  }, [actives, charger]);
  return { analyses, erreur, lues, charger };
}

export type GenreJournaux = "windows" | "web" | "documents" | "fichier";
/** Demande au moteur disque de sortir un fichier de l'image. */
export type ExtraireFichier = (analyse: Analyse, constat: Constat) => void;
type AnalyserJournaux = (analyse: Analyse, genre: GenreJournaux) => void;

interface Lecture {
  analyses: Analyse[];
  preuves: Preuve[];
  erreur?: string;
  annuler?: (analyse: Analyse) => void;
  analyserJournaux?: AnalyserJournaux;
  extraireFichier?: ExtraireFichier;
  /** L'analyse dont on lit les résultats. */
  ouverte?: string;
  ouvrir: (analyse?: string) => void;
}

/** Une ligne par analyse : la preuve, le moteur, l'état, et ce qu'on peut en faire. */
function Liste({ analyses, preuves, annuler, ouvrir }: Lecture) {
  const noms = new Map(preuves.map((p) => [p.id, p.nom]));
  return (
    <ul className="analyses">
      {analyses.map((a) => (
        <li key={a.id}>
          <div>
            <h2 className="mono">{noms.get(a.preuve_id)}</h2>
            <small>{a.motif}</small>
          </div>
          <div>
            {nommerVersion(a.outil, a.version)}
            <br />
            <small>demandée le {formaterDate(a.demandee_le)}</small>
          </div>
          <div>
            <span role="status">
              <EtatAnalyse analyse={a} />
            </span>
            {!a.finie_le && (
              <small>
                {" "}
                depuis <Depuis instant={a.demandee_le} />
              </small>
            )}
            {!a.finie_le && <Etapes etat={a.etat} />}
          </div>
          <div className="suite">
            {annuler && !a.finie_le && !a.annulee_le && (
              <button className="discret" onClick={() => annuler(a)}>
                Arrêter l'analyse
              </button>
            )}
            {a.constats && (
              <button className="discret" onClick={() => ouvrir(a.id)}>
                Voir les résultats
              </button>
            )}
          </div>
          {a.message && (
            <div className="message">
              <p className={a.etat === "echouee" ? "erreur" : "aide"}>{a.message}</p>
            </div>
          )}
        </li>
      ))}
    </ul>
  );
}

function Lire({ analyse, ...props }: Lecture & { analyse: Analyse; fermer?: () => void }) {
  const preuve = props.preuves.find((p) => p.id === analyse.preuve_id);
  return (
    <Resultats
      key={analyse.id}
      analyse={analyse}
      nom={preuve?.nom ?? ""}
      avance={preuve?.avance_s ?? 0}
      analyserJournaux={props.analyserJournaux}
      extraireFichier={props.extraireFichier}
      fermer={props.fermer}
    />
  );
}

/** Toutes les analyses de l'affaire, puis les résultats de celle qu'on ouvre. */
export function Analyses(props: Lecture) {
  const analyse = props.analyses.find((a) => a.id === props.ouverte);
  if (analyse) return <Lire {...props} analyse={analyse} fermer={() => props.ouvrir()} />;
  return (
    <>
      <Titre nom="Analyses">
        Ce que chaque moteur a lu ou lit dans l'affaire. Les moteurs travaillent l'un après l'autre.
      </Titre>
      <Erreur message={props.erreur} />
      {props.analyses.length === 0 && !props.erreur && (
        <p className="vide">
          Aucune analyse. Un analyste en lance une depuis une copie de travail, dans l'écran Preuves.
        </p>
      )}
      {props.analyses.length > 0 && <Liste {...props} />}
    </>
  );
}

const attendus: Record<Source, string> = {
  memoire: "une capture de mémoire Windows",
  disque: "une image de disque",
  documents: "une messagerie, des documents ou l'export d'un téléphone",
  reseau: "une capture réseau",
  journaux: "des journaux Windows ou web",
  programmes: "un programme ou un document suspect",
};

/** Les résultats d'une source, toutes preuves confondues : on choisit l'analyse sans quitter l'écran. */
export function ResultatsDeSource(props: Lecture & { source: Source; nom: string }) {
  const siennes = props.analyses.filter((a) =>
    (sources[props.source].outils as string[]).includes(a.outil),
  );
  const lisibles = siennes.filter((a) => a.constats);
  const autres = dernieres(siennes).filter((a) => !a.constats);
  // Un fichier sorti d'un disque ne doit pas cacher la liste de ceux que le disque contient.
  const lue =
    lisibles.find((a) => a.id === props.ouverte) ??
    lisibles.find((a) => a.outil !== "extraction") ??
    lisibles[0];
  const noms = new Map(props.preuves.map((p) => [p.id, p.nom]));
  return (
    <>
      <Titre
        nom={props.nom}
        actions={
          lue && (
            <label>
              Analyse{" "}
              <select
                value={lue.id}
                onChange={(e) => props.ouvrir(e.target.value)}
              >
                {lisibles.map((a) => (
                  <option key={a.id} value={a.id}>
                    {noms.get(a.preuve_id)}, {nommerOutil(a.outil)}, {formaterDate(a.demandee_le)}
                  </option>
                ))}
              </select>
            </label>
          )
        }
      />
      <Erreur message={props.erreur} />
      {autres.length > 0 && (
        <div style={{ marginBottom: "1rem" }}>
          <Liste {...props} analyses={autres} />
        </div>
      )}
      {siennes.length === 0 && !props.erreur && (
        <p className="vide">
          Rien à lire ici pour l'instant. Déposez {attendus[props.source]}, puis lancez son analyse
          depuis une copie de travail, dans l'écran Preuves.
        </p>
      )}
      {lue && <Lire {...props} analyse={lue} />}
    </>
  );
}

const vues: [TypeConstat, string][] = [
  ["alerte", "Alertes"],
  ["programme_examine", "Fichiers examinés"],
  ["regle_yara", "Règles reconnues"],
  ["capacite", "Capacités"],
  ["texte_programme", "Textes utiles"],
  ["fichier_extrait", "Fichier extrait"],
  ["courriel", "Courriels"],
  ["message", "Messages"],
  ["appel", "Appels"],
  ["contact", "Contacts"],
  ["document", "Documents"],
  ["visiteur_web", "Visiteurs"],
  ["requete_web", "Requêtes reçues"],
  ["evenement", "Événements"],
  ["processus", "Processus"],
  ["connexion", "Connexions"],
  ["zone_executable", "Code en mémoire"],
  ["systeme", "Système"],
  ["fichier_disque", "Fichiers du disque"],
  ["modification_fichier", "Modifications"],
  ["changement_fichier", "Changements notés"],
  ["tache_planifiee", "Tâches planifiées"],
  ["visite_web", "Pages visitées"],
  ["telechargement_web", "Téléchargements"],
  ["execution_programme", "Programmes"],
  ["fichier_ouvert", "Fichiers ouverts"],
  ["corbeille", "Corbeille"],
  ["fichier_en_ligne", "Stockage en ligne"],
  ["programme_installe", "Installés"],
  ["demarrage_automatique", "Démarrages"],
  ["service_windows", "Services"],
  ["compte_windows", "Comptes"],
  ["peripherique_usb", "Clés USB"],
  ["saisie_windows", "Saisies"],
  ["reglage_windows", "Réglages"],
  ["partition", "Partitions"],
  ["fichier_indexe", "Index de recherche"],
  ["document_extrait", "Fichiers à lire"],
  ["journal_windows", "Journaux Windows"],
  ["journal_web", "Journaux web"],
  ["machine", "Machines"],
  ["adresse_externe", "Adresses d'Internet"],
  ["echange_web", "Pages web"],
  ["nom_demande", "Noms demandés"],
  ["session_tls", "Sessions chiffrées"],
  ["certificat", "Certificats"],
  ["fichier", "Fichiers"],
  ["echange", "Autres échanges"],
  ["flux", "Connexions réseau"],
];

/** Le nom d'un type de constat, tel que les résultats le titrent. */
export const typesDeConstat = vues.map(([type]) => type);
export const nommerType = (type: TypeConstat) => vues.find(([code]) => code === type)?.[1] ?? type;

function Resultats(props: {
  analyse: Analyse;
  nom: string;
  avance: number;
  /** Absent quand l'écran ne sort pas d'une liste. */
  fermer?: () => void;
  analyserJournaux?: AnalyserJournaux;
  extraireFichier?: ExtraireFichier;
}) {
  const { analyse, nom, avance, fermer, analyserJournaux } = props;
  const [type, setType] = useState<TypeConstat>(
    () => vues.find(([code]) => analyse.constats?.[code])?.[0] ?? "processus",
  );
  const [recherche, setRecherche] = useState("");
  const [tri, setTri] = useState<Tri>(triVide);
  const [page, setPage] = useState(0);
  const parRegle = type === "alerte" && tri.vue === "regles";
  const [resultat, setResultat] = useState<{
    type: TypeConstat;
    total: number;
    par_page: number;
    constats: Constat[];
  }>();
  const [erreur, setErreur] = useState<string>();
  const [lu, setLu] = useState<Constat>();
  // Le détail d'un constat qui n'est plus dans le tableau tromperait.
  useEffect(() => setLu(undefined), [type, recherche, page, tri]);

  useEffect(() => {
    if (parRegle) return;
    let actuel = true;
    const minuterie = setTimeout(() => {
      const filtres = new URLSearchParams({ type, recherche, page: String(page) });
      if (type === "alerte")
        for (const cle of ["gravite", "machine", "regle"] as const) {
          const valeur = tri[cle];
          if (valeur !== null) filtres.set(cle, valeur);
        }
      appeler<{ total: number; par_page: number; constats: Constat[] }>(
        "GET",
        `/analyses/${analyse.id}/constats?${filtres}`,
      ).then(
        (r) => actuel && (setResultat({ ...r, type }), setErreur(undefined)),
        (e: Error) => actuel && setErreur(e.message),
      );
    }, 200);
    return () => {
      actuel = false;
      clearTimeout(minuterie);
    };
  }, [analyse.id, type, recherche, page, parRegle, tri]);

  return (
    <section aria-label={`Résultats pour ${nom}`}>
      {fermer && (
        <>
          <button className="nu" onClick={fermer}>
            <Icone de={ArrowLeft} />
            Toutes les analyses
          </button>
          <Titre nom={nom} />
        </>
      )}
      <p className="lecture">
        {!fermer && (
          <>
            <span className="mono preuve">{nom}</span>.{" "}
          </>
        )}
        {nommerVersion(analyse.outil, analyse.version)}, {nommerEtat(analyse.etat)} le{" "}
        {analyse.finie_le && formaterDate(analyse.finie_le)}. {analyse.message}
      </p>
      {avance !== 0 && (
        <p className="lecture">
          Horloge de cette machine déclarée {formaterAvance(avance)}. Les heures ci-dessous sont
          celles d'origine ; seule la chronologie les corrige.
        </p>
      )}
      {analyserJournaux &&
        !!(analyse.constats?.document_extrait || analyse.constats?.journal_windows || analyse.constats?.journal_web) && (
        <div className="boutons" style={{ marginBottom: "0.75rem" }}>
          {!!analyse.constats.document_extrait && (
            <button onClick={() => analyserJournaux(analyse, "documents")}>Lire les courriels et documents</button>
          )}
          {!!analyse.constats.journal_windows && (
            <button onClick={() => analyserJournaux(analyse, "windows")}>
              Analyser les journaux Windows
            </button>
          )}
          {!!analyse.constats.journal_web && (
            <button onClick={() => analyserJournaux(analyse, "web")}>Analyser les journaux web</button>
          )}
        </div>
      )}
      {analyserJournaux && !!analyse.constats?.fichier_extrait && (
        <div className="boutons" style={{ marginBottom: "0.75rem" }}>
          <button onClick={() => analyserJournaux(analyse, "fichier")}>Examiner ce fichier</button>
        </div>
      )}
      <div role="group" aria-label="Type de résultat" className="onglets">
          {vues.filter(([code]) => analyse.constats?.[code]).map(([code, libelle]) => (
            <button
              key={code}
              aria-pressed={code === type}
              onClick={() => {
                setType(code);
                setPage(0);
              }}
            >
              {libelle} ({analyse.constats?.[code] ?? 0})
            </button>
          ))}
      </div>
      <div className="filtres">
        <label>
          Chercher{" "}
          <input
            type="search"
            value={recherche}
            onChange={(e) => {
              setRecherche(e.target.value);
              setPage(0);
            }}
          />
        </label>
      </div>
      {type === "alerte" && (
        <FiltresAlertes
          analyse={analyse.id}
          tri={tri}
          changer={(suite) => {
            setTri({ ...tri, ...suite });
            setPage(0);
          }}
        />
      )}
      {parRegle ? (
        <ReglesAlertes
          analyse={analyse.id}
          recherche={recherche}
          tri={tri}
          ouvrir={(regle, gravite) => {
            setTri({ ...tri, vue: "liste", regle, gravite });
            setPage(0);
          }}
        />
      ) : (
        <>
          <Erreur message={erreur} />
          {resultat?.type !== type && !erreur && <Attente />}
          {resultat?.type === type && (
            <>
              <Tableau
                analyse={analyse}
                type={resultat.type}
                constats={resultat.constats}
                extraire={props.extraireFichier}
                lu={lu}
                lire={setLu}
                nom={nom}
              />
              <Pages {...resultat} page={page} aller={setPage} />
            </>
          )}
        </>
      )}
      {analyse.sha256_manifeste && (
        <div className="pied">
          <p className="aide">
            Empreinte du manifeste, inscrite au journal. Le manifeste contient celle de chaque
            sortie brute.
          </p>
          <Empreinte sha256={analyse.sha256_manifeste} />
        </div>
      )}
    </section>
  );
}

export function Pages(props: {
  total: number;
  par_page: number;
  page: number;
  aller: (page: number) => void;
}) {
  const { total, page, aller } = props;
  const pages = Math.max(1, Math.ceil(total / props.par_page));
  return (
    <div className="boutons">
      <span role="status">
        {total.toLocaleString("fr")} {total > 1 ? "résultats" : "résultat"}
        {pages > 1 && `, page ${page + 1} sur ${pages.toLocaleString("fr")}`}
      </span>
      {pages > 1 && (
        <>
          <button className="discret" disabled={page === 0} onClick={() => aller(page - 1)}>
            Page précédente
          </button>
          <button className="discret" disabled={page + 1 >= pages} onClick={() => aller(page + 1)}>
            Page suivante
          </button>
        </>
      )}
    </div>
  );
}

export { instant, texte };
export const adresse = (hote: unknown, port: unknown) => {
  const nom = texte(hote);
  return nom && `${nom.includes(":") ? `[${nom}]` : nom}:${texte(port)}`;
};

const journalExtrait: [string, (c: Constat) => ReactNode][] = [
  [
    "Journal",
    (c) => (
      <>
        <code>{texte(c.donnees.chemin)}</code>
        <small>{octets(c.donnees.octets)}</small>
      </>
    ),
  ],
  ["Empreinte SHA-256", (c) => <code>{texte(c.donnees.sha256)}</code>],
];

const colonnes: Record<TypeConstat, [string, (c: Constat) => ReactNode][]> = {
  ...colonnesDocuments,
  processus: [
    ["PID", (c) => texte(c.donnees.pid)],
    ["Parent", (c) => texte(c.donnees.pid_parent)],
    [
      "Nom",
      (c) => (
        <>
          {texte(c.donnees.nom)}
          {c.donnees.dans_la_liste_active === false && (
            <small className="signal">Absent de la liste active</small>
          )}
          <code>{texte(c.donnees.ligne_de_commande)}</code>
        </>
      ),
    ],
    ["Démarré", (c) => instant(c.date)],
    ["Terminé", (c) => instant(c.donnees.fin)],
  ],
  connexion: [
    ["Protocole", (c) => texte(c.donnees.protocole)],
    ["Adresse locale", (c) => adresse(c.donnees.adresse_locale, c.donnees.port_local)],
    ["Adresse distante", (c) => adresse(c.donnees.adresse_distante, c.donnees.port_distant)],
    ["État", (c) => texte(c.donnees.etat)],
    ["Processus", (c) => `${texte(c.donnees.processus)} (${texte(c.donnees.pid)})`],
    ["Créée", (c) => instant(c.date)],
  ],
  zone_executable: [
    ["Processus", (c) => `${texte(c.donnees.processus)} (${texte(c.donnees.pid)})`],
    [
      "Zone",
      (c) => (
        <>
          {texte(c.donnees.adresse)}
          <small>{octets(c.donnees.octets)}</small>
          {c.donnees.programme === true && <small className="signal">Contient un programme</small>}
        </>
      ),
    ],
    ["Début du contenu", (c) => <code>{texte(c.donnees.contenu)}</code>],
    ["Lu comme instructions", (c) => <code>{texte(c.donnees.instructions)}</code>],
  ],
  alerte: [
    [
      "Gravité",
      (c) => <Gravite code={texte(c.donnees.gravite)} />,
    ],
    ["Date", (c) => instant(c.date)],
    [
      "Alerte",
      (c) => (
        <>
          {texte(c.donnees.regle)}
          <code>{texte(c.donnees.details)}</code>
          {texte(c.donnees.techniques) && <small>ATT&CK : {texte(c.donnees.techniques)}</small>}
          <small>Auteurs de la règle : {texte(c.donnees.auteurs_de_la_regle)}</small>
        </>
      ),
    ],
    [
      "Origine",
      (c) =>
        c.donnees.origine ? (
          <>
            <Extremites donnees={c.donnees} />
            <small>Paquet {texte(c.donnees.paquet)} de la capture</small>
          </>
        ) : (
          <>
            {texte(c.donnees.ordinateur)}
            <small>
              {texte(c.donnees.canal)}, événement {texte(c.donnees.evenement)}
            </small>
            <small>{texte(c.donnees.journal)}</small>
          </>
        ),
    ],
  ],
  evenement: [
    ["Date", (c) => instant(c.date)],
    ["Événement", (c) => <Evenement donnees={c.donnees} />],
    ["Ordinateur", (c) => texte(c.donnees.ordinateur)],
    ["Journal", (c) => <small>{texte(c.donnees.journal)}</small>],
  ],
  systeme: [],
  partition: [
    ["Début (secteur)", (c) => Number(c.donnees.debut).toLocaleString("fr")],
    ["Taille", (c) => (c.donnees.octets === null ? "Inconnue" : octets(c.donnees.octets))],
    ["Description", (c) => texte(c.donnees.description)],
    [
      "Contenu",
      (c) =>
        c.donnees.systeme ? (
          <>
            {texte(c.donnees.systeme)}
            <small>{texte(c.donnees.nom) || "Sans nom"}</small>
            {c.donnees.lue_en_entier === false && (
              <small className="signal">Abîmée : lue en partie</small>
            )}
          </>
        ) : (
          "Non reconnu"
        ),
    ],
    [
      "Formatage",
      (c) => (
        <>
          {instant(c.donnees.formate_le) || "Date inconnue"}
          <Formatage donnees={c.donnees} />
        </>
      ),
    ],
  ],
  fichier_disque: [
    ["Fichier", (c) => <FichierDisque donnees={c.donnees} />],
    ["Créé", (c) => <DateFichier valeur={c.donnees.cree_le} nom={c.donnees.nom_cree_le} />],
    ["Modifié", (c) => <DateFichier valeur={c.donnees.modifie_le} nom={c.donnees.nom_modifie_le} />],
    ["Lu", (c) => instant(c.donnees.lu_le)],
  ],
  changement_fichier: [
    ["Date", (c) => instant(c.date)],
    ["Changement", (c) => <ChangementFichier type={c.type_date} donnees={c.donnees} />],
    ["Dossier", (c) => <code>{texte(c.donnees.dossier) || "Dossier disparu"}</code>],
  ],
  tache_planifiee: [
    ["Créée", (c) => <DateTache donnees={c.donnees} />],
    ["Tâche", (c) => <TachePlanifiee donnees={c.donnees} />],
    ["Déclenchement", (c) => <span className="lignes">{texte(c.donnees.declencheurs) || "Aucun"}</span>],
    [
      "Compte",
      (c) => (
        <>
          {texte(c.donnees.compte) || "Non précisé"}
          {c.donnees.privileges_eleves && <small>Privilèges les plus élevés</small>}
        </>
      ),
    ],
  ],
  visite_web: [
    ["Date", (c) => instant(c.date) || "Inconnue"],
    ["Page", (c) => <VisiteWeb donnees={c.donnees} />],
    ["Navigateur", (c) => <Navigateur donnees={c.donnees} />],
  ],
  telechargement_web: [
    ["Date", (c) => instant(c.date) || "Inconnue"],
    ["Fichier", (c) => <TelechargementWeb donnees={c.donnees} />],
    ["Taille", (c) => (c.donnees.octets === null ? "Inconnue" : octets(c.donnees.octets))],
    ["Navigateur", (c) => <Navigateur donnees={c.donnees} />],
  ],
  execution_programme: [
    ["Date", (c) => <DateProgramme type={c.type_date} date={c.date} />],
    ["Programme", (c) => <Programme donnees={c.donnees} />],
    ["Trace", (c) => <Trace donnees={c.donnees} />],
  ],
  demarrage_automatique: [
    ["Clé modifiée", (c) => instant(c.date) || "Inconnue"],
    ["Commande", (c) => <Demarrage donnees={c.donnees} />],
    ["Compte", (c) => texte(c.donnees.utilisateur) || "Tous"],
  ],
  service_windows: [
    ["Clé modifiée", (c) => instant(c.date) || "Inconnue"],
    ["Service", (c) => <Service donnees={c.donnees} />],
    ["Démarrage", (c) => texte(c.donnees.demarrage)],
    ["Compte", (c) => texte(c.donnees.compte) || "Non précisé"],
  ],
  compte_windows: [
    ["Créé ou renommé", (c) => instant(c.date) || "Inconnu"],
    ["Compte", (c) => <CompteWindows donnees={c.donnees} />],
    [
      "Connexions",
      (c) => (
        <>
          {texte(c.donnees.connexions)}
          <small>Dernière : {instant(c.donnees.derniere_connexion) || "inconnue"}</small>
          {c.donnees.dernier_echec && <small>Dernier échec : {instant(c.donnees.dernier_echec)}</small>}
        </>
      ),
    ],
    ["Mot de passe changé", (c) => instant(c.donnees.mot_de_passe_change_le) || "Inconnu"],
  ],
  peripherique_usb: [
    ["Dernière connexion", (c) => instant(c.donnees.derniere_connexion) || "Inconnue"],
    ["Appareil", (c) => <ClefUsb donnees={c.donnees} />],
    ["Première connexion", (c) => instant(c.donnees.premiere_connexion) || "Inconnue"],
    ["Dernier retrait", (c) => instant(c.donnees.dernier_retrait) || "Inconnu"],
  ],
  saisie_windows: [
    ["Date", (c) => instant(c.date) || "Avant la dernière saisie"],
    ["Saisie", (c) => <Saisie donnees={c.donnees} />],
    ["Compte", (c) => texte(c.donnees.utilisateur)],
  ],
  reglage_windows: [
    ["Réglage", (c) => texte(c.donnees.nom)],
    ["Valeur", (c) => <span className="lignes">{valeurReglage(c)}</span>],
  ],
  journal_windows: journalExtrait,
  journal_web: journalExtrait,
  fichier_extrait: journalExtrait.map(([titre, valeur]) => [titre === "Journal" ? "Fichier" : titre, valeur]),
  programme_examine: [
    [
      "Fichier",
      (c) => (
        <>
          <code>{texte(c.donnees.fichier)}</code>
          <small>
            {[c.donnees.genre, c.donnees.architecture, octets(c.donnees.octets)].filter(Boolean).join(", ")}
          </small>
          <small>SHA-256 : {texte(c.donnees.sha256)}</small>
        </>
      ),
    ],
    [
      "Relevé",
      (c) => (
        <>
          {Number(c.donnees.regles) > 0 ? (
            <span className="signal">Règles YARA reconnues : {texte(c.donnees.regles)}</span>
          ) : (
            "Aucune règle YARA reconnue"
          )}
          <small>Capacités : {texte(c.donnees.capacites)}</small>
          {!!c.donnees.compresse && (
            <small className="signal">Code compressé ou chiffré : {texte(c.donnees.compresse)}</small>
          )}
          {!!c.donnees.limites && <small className="lignes">{texte(c.donnees.limites)}</small>}
        </>
      ),
    ],
    [
      "Ce que le fichier annonce",
      (c) => (
        <>
          {texte(c.donnees.description_annoncee) || "Aucune description"}
          {!!c.donnees.editeur_annonce && <small>Éditeur : {texte(c.donnees.editeur_annonce)}</small>}
          {!!c.donnees.nom_d_origine && <small>Nom d'origine : {texte(c.donnees.nom_d_origine)}</small>}
          {!!c.donnees.date_annoncee && <small>Construit le {instant(c.donnees.date_annoncee)}</small>}
          {!!c.donnees.signature && <small>Signature {texte(c.donnees.signature)}</small>}
        </>
      ),
    ],
  ],
  regle_yara: [
    [
      "Règle",
      (c) => (
        <>
          <code>{texte(c.donnees.regle)}</code>
          <small>{texte(c.donnees.fichier)}</small>
        </>
      ),
    ],
    ["Description", (c) => texte(c.donnees.description) || "Aucune"],
    [
      "Auteur",
      (c) => (
        <>
          {texte(c.donnees.auteur) || "Inconnu"}
          <small>{texte(c.donnees.reference)}</small>
        </>
      ),
    ],
    ["Endroits du fichier", (c) => texte(c.donnees.endroits) || "Tout le fichier"],
  ],
  capacite: [
    [
      "Capacité",
      (c) => (
        <>
          {texte(c.donnees.nom)}
          <small>{texte(c.donnees.fichier)}</small>
        </>
      ),
    ],
    ["Techniques ATT&CK", (c) => <span className="lignes">{texte(c.donnees.techniques) || "Aucune"}</span>],
    ["Domaine", (c) => texte(c.donnees.domaine)],
    ["Adresses du code", (c) => texte(c.donnees.endroits) || "Tout le fichier"],
  ],
  texte_programme: [
    ["Nature", (c) => texte(c.donnees.nature)],
    [
      "Texte",
      (c) => (
        <>
          <code>{texte(c.donnees.texte)}</code>
          <small>{texte(c.donnees.fichier)}</small>
        </>
      ),
    ],
    ["Position", (c) => texte(c.donnees.position)],
  ],
  visiteur_web: [
    [
      "Adresse",
      (c) => (
        <>
          <code>{texte(c.donnees.adresse)}</code>
          <small>
            {nombre(c.donnees.requetes)} requêtes, dont {nombre(c.donnees.refusees)} refusées
          </small>
        </>
      ),
    ],
    ["Indices", (c) => <span className="lignes">{texte(c.donnees.indices) || "Aucun"}</span>],
    [
      "Première et dernière",
      (c) => (
        <>
          {instant(c.donnees.premiere)}
          {c.donnees.derniere !== c.donnees.premiere && <small>{instant(c.donnees.derniere)}</small>}
        </>
      ),
    ],
    ["Logiciels annoncés", (c) => <span className="lignes">{texte(c.donnees.logiciels)}</span>],
  ],
  requete_web: [
    ["Date", (c) => instant(c.date)],
    ["Requête", (c) => <RequeteWeb donnees={c.donnees} />],
    ["Réponse", (c) => texte(c.donnees.statut)],
    [
      "Journal",
      (c) => (
        <>
          <code>{texte(c.donnees.journal)}</code>
          <small>ligne {texte(c.donnees.ligne)}</small>
        </>
      ),
    ],
  ],
  modification_fichier: [
    ["Modifié", (c) => instant(c.date)],
    ["Fichier", (c) => <FichierDisque donnees={c.donnees} />],
  ],
  machine: [
    [
      "Machine",
      (c) => (
        <>
          {texte(c.donnees.nom) || "Sans nom"}
          <small>{texte(c.donnees.domaine)}</small>
        </>
      ),
    ],
    [
      "Adresse",
      (c) => (
        <>
          {texte(c.donnees.adresse)}
          {texte(c.donnees.mac) && <small>MAC {texte(c.donnees.mac)}</small>}
        </>
      ),
    ],
    [
      "Comptes",
      (c) => (
        <>
          {texte(c.donnees.comptes)}
          {texte(c.donnees.personnes) && (
            <small>Noms complets demandés : {texte(c.donnees.personnes)}</small>
          )}
        </>
      ),
    ],
  ],
  adresse_externe: [
    [
      "Adresse",
      (c) => (
        <>
          {texte(c.donnees.adresse)}
          {c.donnees.noms ? (
            <small>{texte(c.donnees.noms)}</small>
          ) : (
            <small className="signal">Aucun nom dans la capture</small>
          )}
        </>
      ),
    ],
    [
      "Ports",
      (c) => (
        <>
          {texte(c.donnees.ports)}
          <small>
            {Number(c.donnees.connexions).toLocaleString("fr")}{" "}
            {c.donnees.connexions === 1 ? "connexion" : "connexions"}, sens {texte(c.donnees.sens)}
          </small>
          {texte(c.donnees.inhabituel) && (
            <small className="signal">Inhabituel : {texte(c.donnees.inhabituel)}</small>
          )}
        </>
      ),
    ],
    ["Machines", (c) => texte(c.donnees.machines)],
    [
      "Volume",
      (c) => (
        <>
          Envoyé : {octets(c.donnees.octets_envoyes)}
          <small>Reçu : {octets(c.donnees.octets_recus)}</small>
        </>
      ),
    ],
    [
      "Période",
      (c) => (
        <>
          {instant(c.donnees.premiere)}
          <small>{instant(c.donnees.derniere)}</small>
          {Number(c.donnees.duree_max_s) >= 3600 && (
            <small>
              Connexion la plus longue : {(Number(c.donnees.duree_max_s) / 3600).toFixed(1).replace(".", ",")} h
            </small>
          )}
        </>
      ),
    ],
  ],
  certificat: [
    ["Vu le", (c) => instant(c.date)],
    ["Certificat", (c) => <Echange type="certificat" donnees={c.donnees} />],
  ],
  ...(Object.fromEntries(
    (["echange_web", "nom_demande", "session_tls", "fichier", "echange", "flux"] as const).map(
      (type) => [
        type,
        [
          ["Date", (c: Constat) => instant(c.date)],
          ["Contenu", (c: Constat) => <Echange type={type} donnees={c.donnees} />],
          ["De, vers", (c: Constat) => <Extremites donnees={c.donnees} />],
        ],
      ],
    ),
  ) as Record<Exclude<TypeReseau, "certificat">, [string, (c: Constat) => ReactNode][]>),
};

/** Ce qui identifie un constat, hors du tableau de son type : ses deux premières colonnes. */
export const Resume = ({ type, constat }: { type: TypeConstat; constat: Constat }) => (
  <>
    {colonnes[type].slice(0, 2).map(([titre, valeur]) => (
      <div key={titre}>{valeur(constat)}</div>
    ))}
  </>
);

export const Extremites = ({ donnees: d }: { donnees: Constat["donnees"] }) => (
  <>
    {adresse(d.origine, d.port_origine) || "Non indiqué"}
    {d.destination && <small>vers {adresse(d.destination, d.port_destination)}</small>}
  </>
);

const nombre = (valeur: unknown) => Number(valeur).toLocaleString("fr");
const octets = (valeur: unknown) => (typeof valeur === "number" ? formaterTaille(valeur) : "volume inconnu");

/** Les journaux de Zeek sans forme commune, nommés pour qui lit. */
const echanges: Record<string, string> = {
  dhcp: "Adresse attribuée (DHCP)", smb_files: "Fichier partagé (SMB)", smb_mapping: "Partage ouvert (SMB)",
  kerberos: "Authentification Kerberos", ntlm: "Authentification NTLM", dce_rpc: "Appel à distance (DCE-RPC)",
  rdp: "Bureau à distance (RDP)", ssh: "Connexion SSH", smtp: "Courriel (SMTP)", ftp: "Transfert FTP",
};

/** Zeek lit l'en-tête d'un programme qui passe sur le réseau ; il ne dit pas entre quelles adresses. */
function ProgrammeTransmis({ details }: { details: string }) {
  const champs = new Map(
    details.split("\n").map((l) => {
      const coupe = l.indexOf(" : ");
      return [l.slice(0, coupe), l.slice(coupe + 3)] as const;
    }),
  );
  const compile = champs.get("compile_ts");
  const secondes = Number(compile);
  return (
    <>
      Programme Windows vu dans la capture
      <small>
        {[champs.get("machine"), champs.get("os"), champs.get("subsystem")].filter(Boolean).join(", ")}
      </small>
      {compile && (
        <small>
          Date de compilation annoncée : {instant(secondes ? new Date(secondes * 1000).toISOString() : compile)}
        </small>
      )}
      {champs.get("id") && <small>Fichier {champs.get("id")} de la capture</small>}
    </>
  );
}

/** Ce qui a circulé, en une phrase. Les valeurs exactes sont dans l'export et les sorties brutes. */
export function Echange({ type, donnees: d }: { type: TypeReseau; donnees: Constat["donnees"] }) {
  switch (type) {
    case "echange_web":
      return (
        <>
          {texte(d.methode)} {texte(d.hote)}
          {d.statut !== null && `, réponse ${texte(d.statut)}`}
          <code>{texte(d.adresse)}</code>
          <small>{texte(d.logiciel)}</small>
        </>
      );
    case "nom_demande":
      return (
        <>
          {texte(d.nom)}
          {texte(d.genre) && ` (${texte(d.genre)})`}
          <small>{texte(d.reponses) || texte(d.code) || "Sans réponse"}</small>
        </>
      );
    case "session_tls":
      return (
        <>
          {texte(d.serveur) || "Serveur non annoncé"}
          <small>
            {texte(d.version)}
            {d.etablie === false && ", session non établie"}
          </small>
        </>
      );
    case "certificat":
      return (
        <>
          {texte(d.sujet)}
          <small>Émis par {texte(d.emetteur)}</small>
          <small>
            Valable du {instant(d.valable_du)} au {instant(d.valable_au)}
          </small>
          <code>SHA-256 {texte(d.empreinte)}</code>
        </>
      );
    case "fichier":
      return (
        <>
          {texte(d.nom) || "Sans nom"}, {texte(d.genre) || "genre inconnu"}, {octets(d.octets)}
          {Number(d.octets_manquants) > 0 && (
            <small className="signal">Incomplet : son empreinte n'est pas celle du fichier d'origine</small>
          )}
          <code>SHA-256 {texte(d.sha256) || "non calculé"}</code>
        </>
      );
    case "flux":
      return (
        <>
          {texte(d.protocole).toUpperCase()}
          {texte(d.service) && `, ${texte(d.service)}`}
          <small>
            Envoyé : {octets(d.octets_envoyes)}. Reçu : {octets(d.octets_recus)}.
          </small>
        </>
      );
    case "echange":
      if (d.journal === "pe") return <ProgrammeTransmis details={texte(d.details)} />;
      return (
        <>
          {echanges[texte(d.journal)] ?? `Échange ${texte(d.journal)}`}
          <code>{texte(d.details)}</code>
        </>
      );
  }
}

const natures: Record<string, string> = { dossier: "Dossier", lien: "Lien", autre: "Élément spécial" };

/** La date d'un volume, et ce qu'elle prouve : un volume FAT la change aussi quand on le renomme. */
export function Formatage({ donnees: d }: { donnees: Constat["donnees"] }) {
  const avant = Number(d.effaces_avant_formatage);
  return (
    <>
      {avant > 0 && (
        <small className="signal">
          Support formaté : les fichiers plus vieux ({nombre(avant)}) sont tous effacés
        </small>
      )}
      {d.formate_le && d.effaces_avant_formatage === 0 ? <small>Formatage, ou simple changement de nom</small> : null}
      {d.formate_le && d.heure_locale === true ? <small>Heure de l'ordinateur, pas en UTC</small> : null}
    </>
  );
}

export const FichierDisque = ({ donnees: d }: { donnees: Constat["donnees"] }) => (
  <>
    <code>{texte(d.chemin)}</code>
    <small>{natures[texte(d.nature)] ?? octets(d.octets)}</small>
    {d.efface === true && <small className="signal">Effacé</small>}
    {d.entree_reutilisee === true && (
      <small className="signal">Entrée réutilisée : la taille et les dates sont celles d'un autre fichier</small>
    )}
    {d.heure_locale === true && <small>Heure de l'ordinateur, pas en UTC</small>}
    {d.sha256 && <small>
        SHA-256 <code>{texte(d.sha256)}</code>
      </small>}
  </>
);

const changements: Record<string, string> = {
  creation: "créé",
  effacement: "effacé",
  renommage: "renommé",
};

/** Une ligne du journal que Windows tient sur chaque volume, valable même si le fichier a disparu. */
export const ChangementFichier = ({ type, donnees: d }: { type: string | null; donnees: Constat["donnees"] }) => (
  <>
    {d.nature === "dossier" ? "Dossier" : "Fichier"} {changements[texte(type)] ?? texte(type)}
    <code>
      {d.ancien_nom && `${texte(d.ancien_nom)} devient `}
      {texte(d.nom)}
    </code>
    {d.ancien_nom && d.ancien_dossier !== d.dossier && (
      <small>Venu de {texte(d.ancien_dossier) || "un dossier disparu"}</small>
    )}
  </>
);

const DateTache = ({ donnees: d }: { donnees: Constat["donnees"] }) => (
  <>
    {instant(d.cree_le)}
    {d.modifie_le !== d.cree_le && <small>Modifiée {instant(d.modifie_le)}</small>}
    {d.date_declaree && <small>Annonce {texte(d.date_declaree)}, à l'heure de l'ordinateur</small>}
  </>
);

export const TachePlanifiee = ({ donnees: d }: { donnees: Constat["donnees"] }) => (
  <>
    <span className="lignes">{texte(d.nom)}</span>
    <code>
      {texte(d.commande) || "Aucune commande"} {texte(d.arguments)}
    </code>
    {d.active === false && <small>Désactivée</small>}
    {d.cachee && <small className="signal">Cachée dans Windows</small>}
  </>
);

export const VisiteWeb = ({ donnees: d }: { donnees: Constat["donnees"] }) => (
  <>
    <span className="lignes">{texte(d.titre)}</span>
    <code>{texte(d.adresse)}</code>
    {d.recupere === true && <small className="signal">Effacée, retrouvée dans une zone libre</small>}
    {!!d.cliche_du && <small className="signal">Copie gardée par Windows le {instant(d.cliche_du)}</small>}
  </>
);

export const RequeteWeb = ({ donnees: d }: { donnees: Constat["donnees"] }) => (
  <>
    <code>
      {texte(d.methode)} {texte(d.adresse)}
    </code>
    <small>
      Depuis {texte(d.origine)}
      {!!d.compte && `, compte ${texte(d.compte)}`}
    </small>
    {!!d.indices && <small className="signal">Indice à vérifier : {texte(d.indices)}</small>}
  </>
);

export const TelechargementWeb = ({ donnees: d }: { donnees: Constat["donnees"] }) => (
  <>
    <code>{texte(d.cible) || "Fichier inconnu"}</code>
    <small>Depuis {texte(d.adresse) || "une adresse inconnue"}</small>
    {d.recupere === true && <small className="signal">Effacé, retrouvé dans une zone libre</small>}
    {!!d.cliche_du && <small className="signal">Copie gardée par Windows le {instant(d.cliche_du)}</small>}
    {d.complet === false && <small className="signal">Inachevé</small>}
  </>
);

export const Navigateur = ({ donnees: d }: { donnees: Constat["donnees"] }) => (
  <>
    {texte(d.navigateur)}
    <small>
      {d.utilisateur ? `Compte ${texte(d.utilisateur)}` : "Compte inconnu"}
      {d.profil && `, profil ${texte(d.profil)}`}
    </small>
  </>
);

const datesProgramme: Record<string, string> = {
  execution: "Lancement",
  modification: "Fichier modifié",
  inventaire: "Inventaire de Windows",
};

const DateProgramme = ({ type, date }: { type: string | null; date: string | null }) => (
  <>
    {instant(date) || "Inconnue"}
    <small>{type && datesProgramme[type]}</small>
  </>
);

export const Programme = ({ donnees: d }: { donnees: Constat["donnees"] }) => (
  <>
    <code>{texte(d.programme)}</code>
    {d.editeur && <small>Éditeur annoncé : {texte(d.editeur)}</small>}
    {d.sha1 && <small>SHA-1 {texte(d.sha1)}</small>}
  </>
);

export const Trace = ({ donnees: d }: { donnees: Constat["donnees"] }) => (
  <>
    {["UserAssist", "BAM", "Prefetch"].includes(texte(d.preuve)) ? "Lancé" : "Présent, peut-être lancé"}
    <small>
      {texte(d.preuve)}
      {d.utilisateur && `, compte ${texte(d.utilisateur)}`}
      {Number(d.nombre) > 0 && `, ${texte(d.nombre)} fois`}
    </small>
  </>
);

export const Demarrage = ({ donnees: d }: { donnees: Constat["donnees"] }) => (
  <>
    <span className="lignes">{texte(d.nom)}</span>
    <code>{texte(d.commande)}</code>
    <small>{texte(d.emplacement)}</small>
  </>
);

export const Service = ({ donnees: d }: { donnees: Constat["donnees"] }) => (
  <>
    <span className="lignes">{texte(d.nom)}</span>
    <code>{[d.commande, d.bibliotheque].filter(Boolean).map(texte).join("\n")}</code>
    {/* « @fichier,-12 » renvoie à un texte rangé dans un fichier de Windows. */}
    {d.nom_affiche && !texte(d.nom_affiche).startsWith("@") && <small>{texte(d.nom_affiche)}</small>}
    {d.pilote && <small>Pilote</small>}
  </>
);

export const CompteWindows = ({ donnees: d }: { donnees: Constat["donnees"] }) => (
  <>
    <span className="lignes">{texte(d.nom)}</span>
    {d.administrateur && <small className="signal">Administrateur</small>}
    {d.desactive && <small>Désactivé</small>}
  </>
);

export const ClefUsb = ({ donnees: d }: { donnees: Constat["donnees"] }) => (
  <>
    <span className="lignes">{texte(d.nom)}</span>
    <small>
      Numéro {texte(d.numero_de_serie)}
      {d.numero_fiable === false && ", donné par Windows : l'appareil n'en a pas"}
    </small>
  </>
);

export const Saisie = ({ donnees: d }: { donnees: Constat["donnees"] }) => (
  <>
    <code>{texte(d.valeur)}</code>
    <small>{texte(d.genre)}</small>
  </>
);

/** Un réglage daté a sa date pour valeur. */
export const valeurReglage = (c: Pick<Constat, "date" | "donnees">) =>
  c.date ? instant(c.date) : texte(c.donnees.valeur);

/** Sous NTFS, le nom du fichier a ses propres dates, plus difficiles à falsifier. */
const DateFichier = ({ valeur, nom }: { valeur: unknown; nom: unknown }) => (
  <>
    {instant(valeur)}
    {typeof nom === "string" && nom !== valeur && <small>Date du nom : {instant(nom)}</small>}
  </>
);

export const Evenement = ({ donnees: d }: { donnees: Constat["donnees"] }) => (
  <>
    {texte(d.source)}, événement {texte(d.evenement)}
    {d.recupere === true && <small className="signal">Récupéré d'une zone libérée du journal</small>}
    {texte(d.lecture) && (
      <small className="signal">Lu {texte(d.lecture)}, qui ne sait pas lire cet enregistrement</small>
    )}
    {texte(d.resume) && <small>{texte(d.resume)}</small>}
    <code>{texte(d.valeurs)}</code>
  </>
);

/** Un clic dans la ligne ouvre le détail, sauf s'il vise un bouton ou s'il termine une sélection. */
export const choisirLigne = (e: MouseEvent, ouvrir: () => void) => {
  if ((e.target as Element).closest("button, a") || window.getSelection()?.toString()) return;
  ouvrir();
};

/** Le contenu vient d'une preuve, peut-être piégée : il s'affiche toujours comme du texte. */
function Tableau(props: {
  analyse: Analyse;
  type: TypeConstat;
  constats: Constat[];
  extraire?: ExtraireFichier;
  /** Le constat dont le détail est ouvert. */
  lu?: Constat;
  lire: (constat?: Constat) => void;
  /** Le nom de la preuve. */
  nom: string;
}) {
  const { analyse, type, constats, lu, lire } = props;
  const dater = (c: Constat): ConstatDate => ({
    ...c, type, analyse_id: analyse.id, preuve_id: analyse.preuve_id, outil: analyse.outil,
    date_origine: c.date,
  });
  if (constats.length === 0) return <p className="vide">Aucun résultat.</p>;
  const extractible = type === "fichier_disque" && !!props.extraire;
  if (type === "systeme")
    return (
      <dl className="systeme">
        {constats.flatMap((c) =>
          Object.entries(c.donnees).map(([cle, valeur]) => (
            <div key={`${c.numero}-${cle}`}>
              <dt>{cle}</dt>
              <dd>{texte(valeur)}</dd>
            </div>
          )),
        )}
      </dl>
    );
  return (
    <>
      <p className="aide">
        {!["machine", "zone_executable", "journal_windows", "journal_web", "partition", "programme_examine", "regle_yara", "capacite", "texte_programme", "fichier_extrait", "document_extrait", "contact"].includes(type) &&
          "Heures en UTC."}
        {aidesDocuments[type]}
        {(type === "journal_windows" || type === "journal_web") &&
          "Journaux sortis de l'image, sans la modifier. Le reste du disque n'est pas extrait."}
        {type === "fichier_extrait" &&
          "Fichier sorti de l'image, sans la modifier et sans le lancer."}
        {type === "programme_examine" &&
          "Aucun fichier n'a été lancé. La date, l'éditeur et la description sont écrits par l'auteur du fichier : ils peuvent mentir."}
        {type === "regle_yara" &&
          "Ressemblances avec des programmes malveillants connus. Une règle peut se tromper, et un programme inconnu n'en déclenche aucune."}
        {type === "capacite" &&
          "Ce que le code sait faire, pas ce qu'il a fait. Un programme honnête a aussi beaucoup de ces capacités. Les noms sont ceux de capa, en anglais."}
        {type === "texte_programme" &&
          "D'abord les textes que le programme cache, puis ceux qui orientent une enquête : adresses, chemins, clés de registre, commandes."}
        {type === "visiteur_web" &&
          " Ceux qui portent un indice d'attaque sont en tête. Un indice est à vérifier ; un visiteur sans indice n'est pas forcément honnête. Le logiciel est celui que le visiteur annonce : il peut mentir."}
        {type === "requete_web" &&
          " Une requête montre une tentative, pas sa réussite. Ce qu'un formulaire envoie (méthode POST) n'est pas dans le journal."}
        {type === "processus" &&
          " Un processus absent de la liste active peut être terminé, caché, ou un reste en mémoire."}
        {type === "fichier_disque" &&
          " Un fichier effacé reste visible tant que sa place n'a pas resservi."}
        {type === "changement_fichier" &&
          " Créations, renommages et effacements que Windows a notés, même pour des fichiers disparus. Il ne garde que les plus récents. Le chemin est celui que le dossier porte aujourd'hui."}
        {type === "tache_planifiee" &&
          " Ce que Windows lance de lui-même. Les tâches rangées dans Microsoft viennent après les autres : la plupart sont livrées avec Windows, mais un intrus peut y cacher la sienne."}
        {type === "visite_web" &&
          " Pages et fichiers ouverts, d'après les navigateurs et l'Explorateur de Windows. Un historique effacé n'apparaît pas."}
        {type === "execution_programme" &&
          " UserAssist, BAM et Prefetch prouvent un lancement et le datent. Amcache et ShimCache montrent que Windows a connu ce programme, pas qu'il a été lancé : leur date n'est pas celle d'un lancement."}
        {type === "demarrage_automatique" &&
          " Ce que le registre lance à l'ouverture d'une session ou à la place d'un programme. La date est celle de la clé : elle vaut pour sa dernière valeur ajoutée ou changée."}
        {type === "service_windows" &&
          " En tête, ceux dont le programme est hors des dossiers de Windows. Windows modifie aussi ces clés de lui-même."}
        {type === "compte_windows" &&
          " Comptes propres à cette machine, sans leurs mots de passe. Ceux d'un domaine n'y sont pas."}
        {type === "saisie_windows" &&
          " Ce qu'une personne a tapé ou ouvert. Windows ne date que la dernière saisie de chaque liste."}
        {type === "zone_executable" &&
          " De la mémoire à la fois modifiable et exécutable, hors de tout fichier. Un code injecté y ressemble, mais des programmes légitimes en créent aussi : c'est un indice à vérifier."}
        {type === "machine" &&
          " Ce que la capture dit de chaque machine : adresses attribuées et sessions ouvertes."}
        {type === "adresse_externe" &&
          " En tête, les adresses sans nom dans la capture ou jointes de façon inhabituelle. C'est un indice à vérifier, pas une preuve : leur nom a pu être demandé avant la capture."}
        {type === "alerte" &&
          " Une alerte est un indice à vérifier. Les plus graves sont en tête."}
      </p>
      <div className={lu ? "avec-detail ouvert" : "avec-detail"}>
      <div className="defilement" tabIndex={0} role="region" aria-label="Tableau des résultats">
        <table>
          <thead>
            <tr>
              <th scope="col">Constat</th>
              {colonnes[type].map(([titre]) => (
                <th key={titre} scope="col">
                  {titre}
                </th>
              ))}
              {extractible && <th scope="col">Examiner</th>}
            </tr>
          </thead>
          <tbody>
            {constats.map((c) => (
              <tr
                key={c.numero}
                className={c.numero === lu?.numero ? "choisissable choisie" : "choisissable"}
                onClick={(e) => choisirLigne(e, () => lire(c))}
              >
                <td>
                  <button className="nu numero" aria-label={`Voir le constat ${c.numero}`} onClick={() => lire(c)}>
                    {c.numero}
                  </button>
                  <Citer constat={dater(c)} />
                </td>
                {colonnes[type].map(([titre, valeur]) => (
                  <td key={titre}>{valeur(c)}</td>
                ))}
                {extractible && (
                  <td>
                    {c.donnees.nature === "fichier" && !!c.donnees.octets && !c.donnees.entree_reutilisee && (
                      <button
                        className="discret"
                        aria-label={`Extraire ${texte(c.donnees.chemin)}`}
                        onClick={() => props.extraire?.(analyse, c)}
                      >
                        Extraire
                      </button>
                    )}
                  </td>
                )}
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      {lu && <DetailConstat constat={dater(lu)} preuve={props.nom} fermer={() => lire()} />}
      </div>
    </>
  );
}
