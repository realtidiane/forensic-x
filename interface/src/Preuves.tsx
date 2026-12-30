import { Check, CircleAlert, ShieldCheck, Upload } from "lucide-react";
import { type FormEvent, type ReactNode, useEffect, useRef, useState } from "react";
import { dernieres, nommerOutil } from "./Analyses";
import { Champ, type DemandeMotif, Erreur, EtatAnalyse, Etapes, Icone, Pastille, valeurs } from "./composants";
import { formaterAvance, formaterDate, formaterJour, formaterTaille, nommerAction } from "./format";
import { Etiquette, Trace, Vignette } from "./Sceau";
import {
  type Affaire, type Analyse, appeler, type Copie, type Entree, envoyer, type Preuve,
} from "./service";

/** Rend vrai si l'action a réussi. */
export type Agir = (action: () => Promise<unknown>, succes: string) => Promise<boolean>;

const GESTES_MAX = 12;
/** Ce que les moteurs laissent toujours libre sur le disque. */
const RESERVE = 2 * 1024 ** 3;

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
      "Plaso relève chaque événement, même anodin, pour l'écran Chronologie. Comptez plusieurs minutes et cinq fois la taille des journaux sur le disque.",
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
      "The Sleuth Kit relève les partitions et les fichiers, effacés compris, avec leurs dates. Il lit aussi les CD, les disques de machines virtuelles et les anciennes copies gardées par Windows, puis sort les courriels, les documents et les journaux. Une image en plusieurs morceaux (.E01, .E02…) se dépose dans une seule archive .zip.",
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
  documents: {
    bouton: "Lire les courriels et documents",
    question: "Lire les courriels et les documents ?",
    consequence:
      "Les messageries (Outlook, Thunderbird, téléphones), les documents, les photos et les archives sont lus sans être ouverts par leur programme. Ce qui est effacé est récupéré quand il en reste des traces, et un nom trompeur est signalé.",
  },
  zeek: {
    bouton: "Décrire les échanges",
    question: "Décrire tous les échanges de la capture réseau ?",
    consequence:
      "Zeek relève les connexions, les noms demandés, les pages web et les fichiers transportés, même anodins.",
  },
};
type Outil = keyof typeof analysesPossibles;


const DISQUE = /\.(dd|img|iso|e01|001|vmdk|vhdx?|vdi|qcow2?|dmg)$/i;
const MESSAGERIE = /\.(pst|ost|eml|emlx|msg|mbox|mbx|vcf|db|sqlite3?|snt|pf|edb|odt|ods|odp|epub|one|jpe?g|png|gif|heic|tiff?|csv|json|xml|html?)$/i;
const SUSPECT = /\.(exe|dll|sys|scr|com|msi|elf|so|ps1|bat|cmd|sh|py|pl|php\d?|phtml|aspx?|jspx?|vbs|jse?|hta|jar|apk)$/i;
/** Un document se lit, et peut aussi cacher un programme. */
const ARCHIVE = /\.(zip|7z|rar|gz|tgz|tar|bz2|xz)$/i;
const BUREAUTIQUE = /\.(do[ct][xm]?|xls[xmb]?|pp[ts][xm]?|rtf|pdf|lnk)$/i;

/** Les analyses qui savent lire une preuve, d'après son nom. */
function analysesAdaptees(p: Preuve): Outil[] {
  const nom = p.nom;
  if (p.origine_id) {
    if (/^journaux-web-.*\.zip$/i.test(nom)) return ["web"];
    if (/^documents-.*\.zip$/i.test(nom)) return ["documents"];
    if (/^fichier-.*\.zip$/i.test(nom)) return ["programme", "documents"];
    if (/\.zip$/i.test(nom)) return ["hayabusa", "plaso"];
  }
  if (/\.zip$/i.test(nom)) return ["documents", "sleuthkit", "hayabusa", "plaso", "web", "programme"];
  if (/\.evtx$/i.test(nom)) return ["hayabusa", "plaso"];
  if (BUREAUTIQUE.test(nom)) return ["documents", "programme"];
  if (MESSAGERIE.test(nom)) return ["documents"];
  if (SUSPECT.test(nom)) return ["programme"];
  // « access.log », « access_log », « access.log.2.gz »…
  if (/[._]log([._-][\w.-]+)?$/i.test(nom)) return ["web"];
  if (/\.(7z|rar)$/i.test(nom)) return ["documents", "sleuthkit"];
  if (/\.(gz|tgz|tar|bz2|xz)$/i.test(nom)) return ["web", "documents", "sleuthkit"];
  if (/\.txt$/i.test(nom)) return ["documents", "web"];
  if (/\.(pcap|pcapng|cap)$/i.test(nom)) return ["suricata", "zeek"];
  if (DISQUE.test(nom)) return ["sleuthkit"];
  if (/\.(dmp|mem|vmem|lime)$/i.test(nom)) return ["volatility"];
  // Un nom sans extension, .raw ou .bin peut désigner un disque, une mémoire ou une boîte MBOX :
  // l'analyste choisit.
  if (/(^[^.]+|\.(raw|bin))$/i.test(nom)) return ["volatility", "sleuthkit", "documents", "programme"];
  return ["documents"];
}

/** Celles à lancer d'abord. Quand le nom ne suffit pas, la nature écrite au dépôt décide ; sinon, l'analyste. */
function analysesConseillees(p: Preuve): Outil[] {
  const adaptees = analysesAdaptees(p);
  if (adaptees.length <= 2) return adaptees;
  const lues: Outil[] = /mémoire/i.test(p.nature)
    ? ["volatility"]
    : /disque/i.test(p.nature)
      ? ["sleuthkit"]
      : /journ/i.test(p.nature)
        ? /web/i.test(p.nature) ? ["web"] : ["hayabusa", "plaso"]
        : /programme/i.test(p.nature)
          ? ["programme"]
          : /courriel|messag|document|téléphone|photo/i.test(p.nature)
            ? ["documents"]
            : [];
  return adaptees.filter((outil) => lues.includes(outil));
}

const dernierControle = (journal: Entree[], preuve: string) =>
  journal.findLast((e) => e.preuve_id === preuve && ["preuve_verifiee", "incident_integrite"].includes(e.action));

/** Le journal de l'affaire. Secondaire : les écrans se lisent sans lui, et l'écran Journal dit l'erreur. */
export function useJournal(affaire: Affaire) {
  const [journal, setJournal] = useState<Entree[]>([]);
  useEffect(() => {
    let actuel = true;
    appeler<Entree[]>("GET", `/affaires/${affaire.id}/historique`).then(
      (r) => actuel && setJournal(r),
      () => undefined,
    );
    return () => {
      actuel = false;
    };
  }, [affaire]);
  return journal;
}

/** Une preuve par ligne, son empreinte dessinée, l'état de l'original et de ses analyses. */
export function ListeDesPreuves(props: {
  affaire: Affaire;
  analyses: Analyse[];
  journal: Entree[];
  choisie: Preuve;
  /** L'écran où mène chaque preuve, après l'adresse de l'affaire. */
  vers: string;
}) {
  const { affaire, analyses, journal } = props;
  return (
    <nav className="v-liste" aria-label="Preuves de l'affaire">
      {[...affaire.preuves].reverse().map((p) => {
        const siennes = analyses.filter((a) => a.preuve_id === p.id && a.etat !== "annulee");
        // Ce qui demande une action passe avant ce qui est fini.
        const parlante =
          siennes.find((a) => a.etat === "en_cours") ??
          siennes.find((a) => !a.finie_le) ??
          dernieres(siennes).find((a) => a.etat === "echouee") ??
          siennes[0];
        const altere = dernierControle(journal, p.id)?.action === "incident_integrite";
        return (
          <a key={p.id} href={`#${affaire.id}/${props.vers}/${p.id}`} aria-current={p === props.choisie || undefined}>
            <Trace sha256={p.sha256} />
            <span>
              <span className="mono">{p.nom}</span>
              <small>
                {p.nature}, {formaterTaille(p.taille)}
              </small>
              <span className="etats">
                <Pastille ton={altere ? "incident" : "succes"} icone={altere ? CircleAlert : ShieldCheck}>
                  {altere ? "Altéré" : "Conforme"}
                </Pastille>
                {parlante ? <EtatAnalyse analyse={parlante} /> : <span className="a-faire">À analyser</span>}
              </span>
            </span>
          </a>
        );
      })}
    </nav>
  );
}

/** Étape 1 : déposer, copier et analyser une preuve sans quitter l'écran. */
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
  const journal = useJournal(affaire);
  const detail = useRef<HTMLDivElement>(null);
  // Sur un écran étroit la fiche est sous la liste : on y va quand la personne choisit.
  useEffect(() => {
    if (choisie && detail.current && detail.current.getBoundingClientRect().top > window.innerHeight / 2)
      detail.current.scrollIntoView({ block: "start" });
  }, [choisie]);
  const preuves = [...affaire.preuves].reverse();
  const preuve = preuves.find((p) => p.id === choisie) ?? preuves[0];
  const deposer = props.deposer && (
    <button className={preuve ? "discret large" : undefined} onClick={props.deposer}>
      <Icone de={Upload} />
      Déposer une preuve
    </button>
  );
  if (!preuve)
    return (
      <div className="vide">
        <p>
          Aucune preuve dans cette affaire.
          {!deposer && " Seul un gardien membre de l'affaire peut en déposer."}
        </p>
        {deposer}
      </div>
    );
  return (
    <div className="deux-volets avec-scelle">
      <div>
        {deposer}
        <ListeDesPreuves affaire={affaire} analyses={analyses} journal={journal} choisie={preuve} vers="preuves" />
      </div>
      <div ref={detail} className="ancre">
        <ParcoursDeLaPreuve
          key={preuve.id}
          affaire={affaire.id}
          preuve={preuve}
          origine={affaire.preuves.find((o) => o.id === preuve.origine_id)}
          copies={affaire.copies.filter((c) => c.preuve_id === preuve.id && !c.detruite_le).reverse()}
          analyses={analyses.filter((a) => a.preuve_id === preuve.id && a.etat !== "annulee")}
          gestes={journal.filter((e) => e.preuve_id === preuve.id)}
          verifiable={props.verifiable}
          copiable={props.copiable}
          agir={props.agir}
          demander={props.demander}
        />
      </div>
      <Etiquette preuve={preuve} reference={affaire.reference} />
    </div>
  );
}

function Pas(props: { rang: number; fait: boolean; titre: string; children: ReactNode }) {
  return (
    <li className={props.fait ? "fait" : undefined}>
      <i aria-hidden="true">{props.fait ? <Icone de={Check} /> : props.rang}</i>
      <div>
        <h3>{props.titre}</h3>
        {props.children}
      </div>
    </li>
  );
}

/** Le chemin d'une preuve : scellée, copiée, analysée, lue. */
function ParcoursDeLaPreuve(props: {
  affaire: string;
  preuve: Preuve;
  origine?: Preuve;
  /** De la plus récente à la plus ancienne. */
  copies: Copie[];
  analyses: Analyse[];
  /** Ce que le journal dit de cette preuve, du plus ancien au plus récent. */
  gestes: Entree[];
  verifiable: boolean;
  copiable: boolean;
  agir: Agir;
  demander: (demande: DemandeMotif) => void;
}) {
  const { preuve: p, copies, analyses, agir } = props;
  const [enCours, setEnCours] = useState<string>();
  const adaptees = analysesAdaptees(p);
  const conseillees = analysesConseillees(p);
  const [copie] = copies;
  const controle = dernierControle(props.gestes, p.id);
  const altere = controle?.action === "incident_integrite";
  const occupee = (c: Copie, outil?: Outil) =>
    analyses.some((a) => a.copie_id === c.id && !a.finie_le && (!outil || a.outil === outil));

  // Les moteurs ouvrent l'image d'une archive à côté de la copie : il faut la place des deux.
  const [libre, setLibre] = useState<number>();
  useEffect(() => {
    if (!props.copiable) return;
    let actif = true;
    appeler<{ libre: number }>("GET", "/analyses/place").then((r) => actif && setLibre(r.libre), () => {});
    return () => {
      actif = false;
    };
  }, [props.copiable, copies.length, analyses.length]);
  const manque = (deCopie: boolean, ouvrir: boolean) => {
    const besoin = (deCopie ? p.taille : 0) + (ouvrir && ARCHIVE.test(p.nom) ? p.taille : 0) + RESERVE;
    if (libre === undefined || libre >= besoin) return undefined;
    return `Place insuffisante\u00a0: il faut au moins ${formaterTaille(besoin)} libres, il en reste ${formaterTaille(libre)}. Libérez de la place avant de commencer, sinon ${deCopie ? "la copie ou l'analyse échouera" : "l'analyse échouera"}.`;
  };
  const place = manque(!copie, conseillees.includes("sleuthkit"));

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
      alerte: manque(true, false),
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
  const analyser = (c: Copie, outil: Outil) =>
    props.demander({
      ...analysesPossibles[outil],
      alerte: manque(false, outil === "sleuthkit"),
      bouton: "Lancer l'analyse",
      suite: (motif) =>
        void lancer(
          "Demande de l'analyse…",
          () => appeler("POST", "/analyses", { copie_id: c.id, outil, motif }),
          "Analyse demandée. Son avancement s'affiche ici.",
        ),
    });
  const copierEtAnalyser = () =>
    props.demander({
      question: "Copier et analyser cette preuve ?",
      consequence: `La copie de ${p.nom} est d'abord comparée à l'original, puis chaque analyse cochée la lit. Chaque acte est inscrit au journal, un par un, à votre nom.`,
      alerte: place,
      bouton: "Copier et lancer",
      champs: (
        <fieldset className="actes">
          <legend>Analyses à lancer</legend>
          {adaptees.map((outil) => (
            <label key={outil}>
              <input type="checkbox" name={outil} defaultChecked={conseillees.includes(outil)} />
              <span>
                <strong>{analysesPossibles[outil].bouton}</strong>
                <small>
                  {analysesPossibles[outil].consequence} Outil : {nommerOutil(outil)}.
                </small>
              </span>
            </label>
          ))}
        </fieldset>
      ),
      verifier: (saisie) =>
        adaptees.some((outil) => saisie[outil]) ? undefined : "Cochez au moins une analyse, ou créez seulement une copie.",
      suite: (motif, saisie) => {
        const choisies = adaptees.filter((outil) => saisie[outil]);
        void lancer(
          "Création de la copie…",
          async () => {
            const creee = await appeler<{ id: string }>("POST", `/preuves/${p.id}/copies`, { motif });
            const refus: string[] = [];
            for (const outil of choisies)
              await appeler("POST", "/analyses", { copie_id: creee.id, outil, motif }).catch((e: Error) =>
                refus.push(`${nommerOutil(outil)} : ${e.message}`),
              );
            if (refus.length)
              throw new Error(
                `La copie est créée et vérifiée, mais ${refus.length > 1 ? "des analyses n'ont" : "une analyse n'a"} pas été lancée${refus.length > 1 ? "s" : ""}. ${refus.join(" ")}`,
              );
          },
          choisies.length > 1
            ? `Copie de travail créée et vérifiée. ${choisies.length} analyses demandées.`
            : "Copie de travail créée et vérifiée. Analyse demandée.",
        );
      },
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

  const lues = analyses.filter((a) => a.constats);
  const montrees = dernieres(analyses);
  return (
    <section className="parcours-preuve" aria-label={p.nom}>
      <header>
        <Vignette nature={p.nature} grande />
        <div>
          <h2 className="mono">{p.nom}</h2>
          <p className="aide">
            {p.nature}, {formaterTaille(p.taille)}
          </p>
        </div>
        {enCours && <span role="status">{enCours}</span>}
      </header>
      <ol>
        <Pas rang={1} fait titre="Déposée et scellée">
          <p className="aide">
            Le {formaterDate(p.deposee_le)}. Remise par {p.remettant}, {p.lieu}
            {props.origine && <>, <span>depuis {props.origine.nom}</span></>}. L'original ne sera plus jamais modifié.
          </p>
          {controle && (
            <p className={altere ? "erreur" : "aide"}>
              {altere
                ? `L'original ne correspond plus à son empreinte, constaté le ${formaterDate(controle.date_utc)}. Suspendez son analyse et prévenez le responsable.`
                : `Original relu et conforme le ${formaterDate(controle.date_utc)}.`}
            </p>
          )}
          {p.avance_s !== 0 && (
            <p className="aide">
              Horloge de la machine {formaterAvance(p.avance_s)}
              {props.origine ? ", d'après la preuve d'origine" : ", déclaration inscrite au journal"}.
            </p>
          )}
          {(props.verifiable || (props.copiable && !p.origine_id)) && (
            <div className="boutons">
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
            </div>
          )}
          <details className="plus">
            <summary>Réception et chaîne de conservation</summary>
            <dl className="fiche-dl">
              <dt>Reçue le</dt>
              <dd>{formaterDate(p.recue_le)}</dd>
              <dt>Collecte</dt>
              <dd>{p.methode}</dd>
              <dt>Motif</dt>
              <dd>{p.motif}</dd>
              <dt>Autorisation</dt>
              <dd>{p.autorisation}</dd>
              <dt>Conservation</dt>
              <dd>jusqu'au {formaterJour(p.conserver_jusqu_au)}</dd>
            </dl>
            <Gestes gestes={props.gestes} />
          </details>
        </Pas>
        <Pas rang={2} fait={!!copie} titre={copie ? "Copie de travail vérifiée" : "Copier, puis analyser la copie"}>
          {copie ? (
            <ul className="copies">
              {copies.map((c) => (
                <li key={c.id}>
                  <span>
                    Créée le {formaterDate(c.creee_le)}, identique à l'original
                    <code>{c.emplacement}</code>
                  </span>
                  {props.copiable && !occupee(c) && (
                    <button className="discret" disabled={!!enCours} onClick={() => detruire(c)}>
                      Détruire la copie
                    </button>
                  )}
                </li>
              ))}
            </ul>
          ) : (
            <p className="aide">
              On ne travaille jamais sur l'original. La plateforme en fait une copie, la compare à l'empreinte, puis
              l'analyse.
              {!props.copiable && " Un analyste membre de l'affaire s'en charge."}
            </p>
          )}
          {props.copiable && place && !analyses.some((a) => !a.finie_le) && <p className="erreur">{place}</p>}
          {props.copiable && (
            <div className="boutons">
              {!copie && adaptees.length > 0 && (
                <button disabled={!!enCours} onClick={copierEtAnalyser}>
                  Copier et analyser
                </button>
              )}
              <button className="discret" disabled={!!enCours} onClick={copier}>
                Créer une copie de travail
              </button>
            </div>
          )}
        </Pas>
        <Pas
          rang={3}
          fait={montrees.length > 0 && montrees.every((a) => a.constats)}
          titre={montrees.length || copie ? "Analyses" : "Suivre les analyses"}
        >
          {montrees.length > 0 && (
            <ul className="rangs">
              {montrees.map((a) => (
                <li key={a.id}>
                  <div>
                    <span className="deux">
                      {nommerOutil(a.outil)}
                      <small>
                        {a.message ||
                          (a.finie_le ? `finie le ${formaterDate(a.finie_le)}` : `demandée le ${formaterDate(a.demandee_le)}`)}
                      </small>
                    </span>
                    {a.finie_le || a.annulee_le ? <EtatAnalyse analyse={a} /> : <Etapes etat={a.etat} />}
                  </div>
                </li>
              ))}
            </ul>
          )}
          {montrees.length === 0 && !copie && (
            <p className="aide">Leur avancement paraîtra ici. Vous pouvez quitter l'écran pendant qu'elles travaillent.</p>
          )}
          {props.copiable && copie && (
            <div className="boutons">
              {adaptees.length === 0 && <span className="aide">Aucune analyse pour ce type de fichier.</span>}
              {adaptees.map((outil) =>
                occupee(copie, outil) ? (
                  <Pastille key={outil} ton="vif">
                    <span role="status">{nommerOutil(outil)} : déjà demandée</span>
                  </Pastille>
                ) : (
                  <button
                    key={outil}
                    className={analyses.length ? "discret" : undefined}
                    disabled={!!enCours}
                    onClick={() => analyser(copie, outil)}
                  >
                    {analysesPossibles[outil].bouton}
                  </button>
                ),
              )}
            </div>
          )}
        </Pas>
        <Pas rang={4} fait={false} titre="Lire les résultats">
          {lues.length > 0 ? (
            <a className="action" href={`#${props.affaire}/comprendre/preuve/${p.id}`}>
              Lire les résultats de cette preuve
            </a>
          ) : (
            <p className="aide">Ils paraîtront ici dès que la première analyse sera finie.</p>
          )}
        </Pas>
      </ol>
    </section>
  );
}

function Gestes({ gestes }: { gestes: Entree[] }) {
  if (!gestes.length) return null;
  return (
    <>
      <h3>Chaîne de conservation</h3>
      <ol className="chaine courte">
        {gestes.slice(-GESTES_MAX).map((e) => (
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
      {gestes.length > GESTES_MAX && (
        <p className="aide">Les {GESTES_MAX} derniers gestes. Tous sont dans le journal.</p>
      )}
    </>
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

