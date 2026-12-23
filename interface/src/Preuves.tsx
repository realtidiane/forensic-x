import { CircleAlert, ShieldCheck, Upload } from "lucide-react";
import { type FormEvent, useEffect, useRef, useState } from "react";
import { nommerOutil, sources } from "./Analyses";
import {
  Champ, type DemandeMotif, Empreinte, Erreur, EtatAnalyse, Icone, Pastille, Titre, valeurs,
} from "./composants";
import { formaterAvance, formaterDate, formaterJour, formaterTaille, nommerAction } from "./format";
import {
  type Affaire, type Analyse, appeler, type Copie, type Entree, envoyer, type Preuve,
} from "./service";

/** Rend vrai si l'action a réussi. */
export type Agir = (action: () => Promise<unknown>, succes: string) => Promise<boolean>;

const GESTES_MAX = 12;

const analysesPossibles = {
  volatility: {
    bouton: "Analyser la mémoire",
    question: "Analyser la mémoire ?",
    consequence:
      "Volatility 3 lit la copie et relève les processus et les connexions. Il faut une capture de mémoire Windows.",
  },
  hayabusa: {
    bouton: "Analyser les journaux",
    question: "Analyser les journaux Windows ?",
    consequence:
      "Hayabusa cherche des traces d'attaque dans un journal .evtx, ou dans une archive .zip qui en contient.",
  },
  plaso: {
    bouton: "Dater les événements",
    question: "Dater tous les événements des journaux ?",
    consequence:
      "Plaso relève chaque événement, même anodin, pour l'onglet Chronologie. Comptez plusieurs minutes et cinq fois la taille des journaux sur le disque.",
  },
  suricata: {
    bouton: "Chercher des attaques",
    question: "Chercher des attaques dans la capture réseau ?",
    consequence:
      "Suricata compare la capture à des règles connues. Un échange chiffré ou une attaque récente peut lui échapper.",
  },
  sleuthkit: {
    bouton: "Lister les fichiers",
    question: "Lister les fichiers du disque ?",
    consequence:
      "The Sleuth Kit relève les partitions et les fichiers, effacés compris, avec leurs dates. Il sort aussi les journaux de Windows et des serveurs web. Une image en plusieurs morceaux (.E01, .E02…) se dépose dans une seule archive .zip.",
  },
  web: {
    bouton: "Lire le journal web",
    question: "Lire le journal de ce serveur web ?",
    consequence:
      "Chaque requête reçue est relevée, avec les visiteurs et les indices d'attaque. Il faut le journal des accès d'Apache, de nginx ou d'IIS, seul, compressé ou dans une archive.",
  },
  programme: {
    bouton: "Examiner le programme",
    question: "Examiner ce programme, sans le lancer ?",
    consequence:
      "YARA le compare à des programmes malveillants connus, capa décrit ce que son code sait faire et FLOSS cherche ses textes cachés. Jusqu'à 20 fichiers par archive .zip, au besoin avec le mot de passe « infected ».",
  },
  zeek: {
    bouton: "Décrire les échanges",
    question: "Décrire tous les échanges de la capture réseau ?",
    consequence:
      "Zeek relève les connexions, les noms demandés, les pages web et les fichiers transportés, même anodins.",
  },
};
type Outil = keyof typeof analysesPossibles;


/** Les preuves de l'affaire à gauche, la fiche de celle qu'on lit à droite. */
export function Preuves(props: {
  affaire: Affaire;
  analyses: Analyse[];
  /** Celle que l'adresse désigne ; sans elle, la dernière déposée. */
  choisie?: string;
  deposer?: () => void;
  verifiable: boolean;
  copiable: boolean;
  agir: Agir;
  demander: (demande: DemandeMotif) => void;
}) {
  const { affaire, analyses, choisie } = props;
  const [journal, setJournal] = useState<Entree[]>([]);
  const detail = useRef<HTMLDivElement>(null);
  useEffect(() => {
    let actuel = true;
    // Secondaire : la fiche se lit sans son histoire, que l'écran Journal montre aussi.
    appeler<Entree[]>("GET", `/affaires/${affaire.id}/historique`).then(
      (r) => actuel && setJournal(r),
      () => undefined,
    );
    return () => {
      actuel = false;
    };
  }, [affaire]);
  // Sur un écran étroit la fiche est sous la liste : on y va quand la personne choisit.
  useEffect(() => {
    if (choisie && detail.current && detail.current.offsetTop > window.innerHeight / 2)
      detail.current.scrollIntoView({ block: "start" });
  }, [choisie]);

  const preuves = [...affaire.preuves].reverse();
  const preuve = preuves.find((p) => p.id === choisie) ?? preuves[0];
  const total = preuves.reduce((somme, p) => somme + p.taille, 0);
  const controle = (id: string) =>
    journal.findLast((e) => e.preuve_id === id && ["preuve_verifiee", "incident_integrite"].includes(e.action));
  const verifiee = preuve && controle(preuve.id);

  return (
    <>
      <Titre
        nom="Preuves"
        actions={
          props.deposer && (
            <button onClick={props.deposer}>
              <Icone de={Upload} />
              Déposer une preuve
            </button>
          )
        }
      >
        {preuves.length > 0 &&
          `${preuves.length} ${preuves.length > 1 ? "preuves" : "preuve"}, ${formaterTaille(total)} au coffre`}
      </Titre>
      {!preuve ? (
        <p className="vide">
          Aucune preuve dans cette affaire.
          {!props.deposer && " Seul un gardien membre de l'affaire peut en déposer."}
        </p>
      ) : (
        <div className="avec-detail ouvert">
          <div className="defilement" tabIndex={0} role="region" aria-label="Preuves de l'affaire">
            <table>
              <thead>
                <tr>
                  <th scope="col">Preuve</th>
                  <th scope="col" className="nombre">
                    Taille
                  </th>
                  <th scope="col">Déposée</th>
                  <th scope="col">Original</th>
                  <th scope="col">Analyses</th>
                </tr>
              </thead>
              <tbody>
                {preuves.map((p) => {
                  const siennes = analyses.filter((a) => a.preuve_id === p.id && a.etat !== "annulee");
                  // Ce qui demande une action passe avant ce qui est fini.
                  const parlante =
                    siennes.find((a) => a.etat === "en_cours") ??
                    siennes.find((a) => !a.finie_le) ??
                    siennes.find(
                      (a) => a.etat === "echouee" && siennes.find((b) => b.outil === a.outil) === a,
                    ) ??
                    siennes[0];
                  const altere = controle(p.id)?.action === "incident_integrite";
                  const source = Object.values(sources).find((s) => siennes.some((a) => s.outils.includes(a.outil)));
                  return (
                    <tr key={p.id} className={p === preuve ? "vers choisie" : "vers"}>
                      <td className="texte">
                        <a
                          className="nom mono"
                          href={`#${affaire.id}/preuves/${p.id}`}
                          aria-current={p === preuve || undefined}
                        >
                          {p.nom}
                        </a>
                        <small>
                          {source && <Icone de={source.icone} />} {p.nature}
                        </small>
                      </td>
                      <td className="nombre">{formaterTaille(p.taille)}</td>
                      <td>{formaterDate(p.deposee_le)}</td>
                      <td>
                        <Pastille ton={altere ? "incident" : "succes"} icone={altere ? CircleAlert : ShieldCheck}>
                          {altere ? "Altéré" : "Conforme"}
                        </Pastille>
                      </td>
                      <td>
                        {parlante ? (
                          <EtatAnalyse analyse={parlante} />
                        ) : (
                          <span className="aide">Aucune</span>
                        )}
                        {siennes.length > 1 && <small>{siennes.length} analyses</small>}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
          <div ref={detail}>
            <FichePreuve
              key={preuve.id}
              preuve={preuve}
              origine={affaire.preuves.find((o) => o.id === preuve.origine_id)}
              copies={affaire.copies.filter((c) => c.preuve_id === preuve.id && !c.detruite_le)}
              verifiable={props.verifiable}
              copiable={props.copiable}
              analysees={new Set(analyses.filter((a) => !a.finie_le).map((a) => `${a.copie_id} ${a.outil}`))}
              gestes={journal.filter((e) => e.preuve_id === preuve.id)}
              verifiee={verifiee?.action === "preuve_verifiee" ? verifiee.date_utc : undefined}
              agir={props.agir}
              demander={props.demander}
            />
          </div>
        </div>
      )}
    </>
  );
}

function FichePreuve(props: {
  preuve: Preuve;
  origine?: Preuve;
  copies: Copie[];
  verifiable: boolean;
  copiable: boolean;
  analysees: Set<string>;
  /** Ce que le journal dit de cette preuve, du plus ancien au plus récent. */
  gestes: Entree[];
  verifiee?: string;
  agir: Agir;
  demander: (demande: DemandeMotif) => void;
}) {
  const { preuve: p, copies, agir } = props;
  const [enCours, setEnCours] = useState<string>();

  async function lancer(etat: string, action: () => Promise<unknown>, succes: string) {
    setEnCours(etat);
    await agir(action, succes);
    setEnCours(undefined);
  }
  const verifier = () =>
    lancer(
      "Relecture de l'original…",
      () => appeler("POST", `/preuves/${p.id}/verification`),
      `${p.nom} : original intact.`,
    );
  const copier = () =>
    props.demander({
      question: "Créer une copie de travail ?",
      consequence: `La copie de ${p.nom} est comparée à l'original avant usage.`,
      bouton: "Créer la copie",
      suite: (motif) =>
        void lancer(
          "Création de la copie…",
          () => appeler("POST", `/preuves/${p.id}/copies`, { motif }),
          "Copie de travail créée et vérifiée.",
        ),
    });
  const regler = () =>
    props.demander({
      question: "Déclarer un décalage d'horloge ?",
      consequence: `Pour une machine qui n'était pas à l'heure. La chronologie corrige les dates de ${p.nom} et montre toujours l'heure d'origine. La preuve ne change pas. Zéro partout annule le décalage.`,
      bouton: "Déclarer le décalage",
      champs: <ChampsHorloge avance={p.avance_s} />,
      verifier: (saisie) =>
        lireAvance(saisie) === p.avance_s ? "Ce décalage est déjà celui de la preuve." : undefined,
      suite: (motif, saisie) =>
        void lancer(
          "Inscription du décalage…",
          () => appeler("POST", `/preuves/${p.id}/horloge`, { avance_s: lireAvance(saisie), motif }),
          "Décalage d'horloge inscrit au journal.",
        ),
    });
  const adaptees: Outil[] = /^journaux-web-.*\.zip$/i.test(p.nom) && p.origine_id
    ? ["web"]
    : /^fichier-.*\.zip$/i.test(p.nom) && p.origine_id
    ? ["programme"]
    : /\.(evtx|zip)$/i.test(p.nom)
    ? /zip$/i.test(p.nom) && !p.origine_id
      ? ["hayabusa", "plaso", "web", "sleuthkit", "programme"]
      : ["hayabusa", "plaso"]
    : /\.(exe|dll|sys|scr|com|msi|elf|so|ps1|bat|cmd|sh|py|pl|php\d?|phtml|aspx?|jspx?|vbs|jse?|hta|do[ct][xm]?|xls[xmb]?|pp[ts][xm]?|rtf|pdf|lnk|jar|apk)$/i.test(p.nom)
      ? ["programme"]
    : // « access.log », « access_log », « access.log.2.gz »…
      /([._]log([._-][\w.-]+)?|\.(txt|gz|tgz|tar))$/i.test(p.nom)
      ? ["web"]
    : /\.(pcap|pcapng|cap)$/i.test(p.nom)
      ? ["suricata", "zeek"]
      : /\.(dd|img|e01)$/i.test(p.nom)
        ? ["sleuthkit"]
        : /\.(dmp|mem|vmem|lime)$/i.test(p.nom)
          ? ["volatility"]
          : // Un nom sans extension, .raw ou .bin peut désigner un disque comme une mémoire :
            // l'analyste choisit.
            /(^[^.]+|\.(raw|bin))$/i.test(p.nom)
            ? ["volatility", "sleuthkit", "programme"]
            : [];
  const analyser = (copie: Copie, outil: Outil) =>
    props.demander({
      ...analysesPossibles[outil],
      bouton: "Lancer l'analyse",
      suite: (motif) =>
        void lancer(
          "Demande de l'analyse…",
          () => appeler("POST", "/analyses", { copie_id: copie.id, outil, motif }),
          "Analyse demandée. Son avancement est dans l'onglet Analyses.",
        ),
    });
  const detruire = (copie: Copie) =>
    props.demander({
      question: "Détruire cette copie de travail ?",
      consequence: "L'original reste dans le coffre.",
      bouton: "Détruire la copie",
      suite: (motif) =>
        void lancer(
          "Destruction de la copie…",
          () => appeler("POST", `/copies/${copie.id}/destruction`, { motif }),
          "Copie de travail détruite.",
        ),
    });

  return (
    <section className="detail" aria-label={p.nom}>
      <header>
        <div>
          <h2 className="mono">{p.nom}</h2>
          <p className="aide">
            {p.nature}, {formaterTaille(p.taille)}
          </p>
        </div>
      </header>
      <div className="scelle">
        <small>
          SHA-256 de l'original
          {props.verifiee && `, revérifié le ${formaterDate(props.verifiee)}`}
        </small>
        <Empreinte sha256={p.sha256} />
      </div>
      <div className="boutons">
        {props.copiable && (
          <button className="discret" disabled={!!enCours} onClick={copier}>
            Créer une copie de travail
          </button>
        )}
        {props.verifiable && (
          <button className="discret" disabled={!!enCours} onClick={verifier}>
            Vérifier l'original
          </button>
        )}
        {props.copiable && !p.origine_id && (
          <button className="discret" disabled={!!enCours} onClick={regler}>
            Déclarer un décalage d'horloge
          </button>
        )}
        {enCours && <span role="status">{enCours}</span>}
      </div>
      {copies.length > 0 && (
        <section>
          <h3>{copies.length > 1 ? "Copies de travail" : "Copie de travail"}</h3>
          <ul className="copies">
            {copies.map((c) => (
              <li key={c.id}>
                <span>
                  Créée le {formaterDate(c.creee_le)}
                  <code>{c.emplacement}</code>
                </span>
                {props.copiable && (
                  <span className="boutons">
                    {adaptees.length === 0 && <span>Aucune analyse pour ce type de fichier.</span>}
                    {adaptees.map((outil) =>
                      props.analysees.has(`${c.id} ${outil}`) ? (
                        <Pastille key={outil} ton="vif">
                          <span role="status">{nommerOutil(outil)} : analyse en cours</span>
                        </Pastille>
                      ) : (
                        <button key={outil} disabled={!!enCours} onClick={() => analyser(c, outil)}>
                          {analysesPossibles[outil].bouton}
                        </button>
                      ),
                    )}
                    {!adaptees.some((outil) => props.analysees.has(`${c.id} ${outil}`)) && (
                      <button className="discret" disabled={!!enCours} onClick={() => detruire(c)}>
                        Détruire la copie
                      </button>
                    )}
                  </span>
                )}
              </li>
            ))}
          </ul>
        </section>
      )}
      <section>
        <h3>Réception</h3>
        <dl className="fiche-dl">
          <dt>Remise par</dt>
          <dd>
            {p.remettant}, {p.lieu}, le {formaterDate(p.recue_le)}
          </dd>
          <dt>Collecte</dt>
          <dd>
            {p.methode}
            {props.origine && `, depuis ${props.origine.nom}`}
          </dd>
          {p.avance_s !== 0 && (
            <>
              <dt>Horloge</dt>
              <dd>
                {formaterAvance(p.avance_s)}
                {props.origine ? ", d'après la preuve d'origine" : ", déclaration inscrite au journal"}
              </dd>
            </>
          )}
          <dt>Autorisation</dt>
          <dd>{p.autorisation}</dd>
          <dt>Conservation</dt>
          <dd>jusqu'au {formaterJour(p.conserver_jusqu_au)}</dd>
        </dl>
      </section>
      {props.gestes.length > 0 && (
        <section>
          <h3>Chaîne de conservation</h3>
          <ol className="chaine courte">
            {props.gestes.slice(-GESTES_MAX).map((e) => (
              <li key={e.sequence} className={e.action.startsWith("incident") ? "incident" : undefined}>
                <div>
                  <strong>{nommerAction(e.action)}</strong>
                  {e.action === "analyse_demandee" || e.action === "analyse_finie"
                    ? `, ${nommerOutil(String(e.details.outil))}`
                    : ""}
                  <br />
                  <small>
                    <time dateTime={e.date_utc}>{formaterDate(e.date_utc)}</time>, {e.acteur.split(" (")[0]}
                  </small>
                </div>
              </li>
            ))}
          </ol>
          {props.gestes.length > GESTES_MAX && (
            <p className="aide">Les {GESTES_MAX} derniers gestes. Tous sont dans le journal.</p>
          )}
        </section>
      )}
    </section>
  );
}

const unites = [
  ["jours", "Jours", 86_400, 18_000],
  ["heures", "Heures", 3600, 23],
  ["minutes", "Minutes", 60, 59],
  ["secondes", "Secondes", 1, 59],
] as const;

const lireAvance = (saisie: Record<string, string>) => {
  const total = unites.reduce((somme, [nom, , taille]) => somme + Number(saisie[nom]) * taille, 0);
  return saisie.sens === "retard" && total ? -total : total;
};

function ChampsHorloge({ avance }: { avance: number }) {
  let reste = Math.abs(avance);
  return (
    <>
      <div className="champ">
        <label htmlFor="sens">L'horloge de la machine était</label>
        <select id="sens" name="sens" defaultValue={avance < 0 ? "retard" : "avance"} autoFocus>
          <option value="avance">en avance</option>
          <option value="retard">en retard</option>
        </select>
      </div>
      <div className="duree">
        {unites.map(([nom, libelle, taille, max]) => {
          const valeur = Math.floor(reste / taille);
          reste %= taille;
          return (
            <Champ key={nom} nom={nom} libelle={libelle} type="number" min={0} max={max} defaultValue={valeur} />
          );
        })}
      </div>
    </>
  );
}

export function Depot(props: {
  affaire: string;
  fermer: () => void;
  termine: (avertissement: string | null) => Promise<void>;
}) {
  const [erreur, setErreur] = useState<string>();
  const [part, setPart] = useState<number>();

  useEffect(() => {
    if (part === undefined) return;
    const retenir = (e: BeforeUnloadEvent) => e.preventDefault();
    window.addEventListener("beforeunload", retenir);
    return () => window.removeEventListener("beforeunload", retenir);
  }, [part]);

  async function deposer(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    const formulaire = e.currentTarget;
    const fichier = new FormData(formulaire).get("fichier") as File;
    const { recue_le, sha256, ...champs } = valeurs(formulaire);
    setErreur(undefined);
    setPart(0);
    try {
      const { id } = await appeler<{ id: string }>("POST", `/affaires/${props.affaire}/receptions`, {
        ...champs,
        nom: fichier.name,
        recue_le: new Date(recue_le ?? "").toISOString(),
        sha256: sha256?.trim() || null,
      });
      const resultat = await envoyer(`/receptions/${id}/contenu`, fichier, setPart);
      await props.termine(resultat.avertissement);
    } catch (e) {
      setErreur((e as Error).message);
      setPart(undefined);
    }
  }

  return (
    <form className="formulaire" onSubmit={deposer}>
      <h1>Déposer une preuve</h1>
      <p className="aide">
        L'original est chiffré, relu en entier, puis inscrit au journal. Il ne pourra plus être
        modifié ni supprimé.
      </p>
      <fieldset disabled={part !== undefined}>
        <Champ nom="fichier" libelle="Fichier" type="file" />
        <Champ
          nom="sha256"
          libelle="Empreinte SHA-256 fournie"
          required={false}
          pattern="\s*[0-9a-fA-F]{64}\s*"
          title="64 caractères, chiffres et lettres de a à f"
          aide="Un écart avec le fichier reçu bloque le dépôt et ouvre un incident."
        />
        <Champ nom="nature" libelle="Nature" aide="Mémoire vive, image disque, journaux…" />
        <div className="paire">
          <Champ nom="remettant" libelle="Remise par" />
          <Champ nom="lieu" libelle="Lieu" />
          <Champ nom="recue_le" libelle="Reçue le" type="datetime-local" />
          <Champ nom="conserver_jusqu_au" libelle="À conserver jusqu'au" type="date" />
        </div>
        <Champ nom="methode" libelle="Méthode de collecte" />
        <Champ nom="motif" libelle="Motif" />
        <Champ nom="autorisation" libelle="Autorisation écrite" aide="Référence du document." />
      </fieldset>
      <Erreur message={erreur} />
      {part !== undefined ? (
        <p role="status">
          <progress value={part} />{" "}
          {part < 1 ? `Envoi : ${Math.floor(part * 100)} %` : "Relecture du coffre…"}
        </p>
      ) : (
        <div className="boutons">
          <button>Déposer la preuve</button>
          <button type="button" className="discret" onClick={props.fermer}>
            Annuler
          </button>
        </div>
      )}
    </form>
  );
}

