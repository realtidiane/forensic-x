import {
  CalendarClock, FileText, HardDrive, LayoutDashboard, Link2, type LucideIcon, ScanSearch, ScrollText,
  Users,
} from "lucide-react";
import { type FormEvent, useCallback, useEffect, useState } from "react";
import { Analyses, type ExtraireFichier, type GenreJournaux, nommerOutil, nommerVersion, useAnalyses } from "./Analyses";
import { Chronologie } from "./Chronologie";
import { Liens } from "./Liens";
import { Citations, Rapport } from "./Rapport";
import {
  Champ,
  type DemandeMotif,
  DialogueMotif,
  Empreinte,
  Erreur,
  Icone,
  nommerEtat,
  valeurs,
} from "./composants";
import { formaterAvance, formaterDate, formaterJour, formaterTaille, nommerAction } from "./format";
import { type Onglet, Synthese } from "./Synthese";
import {
  type Activite,
  type Affaire,
  type Analyse,
  appeler,
  type ConstatDate,
  type Copie,
  type Decision,
  type Entree,
  envoyer,
  type Lien,
  type Moi,
  type Phrase,
  type Personne,
  type Preuve,
  telecharger,
} from "./service";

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

export const onglets: { code: Onglet; nom: string; icone: LucideIcon }[] = [
  { code: "synthese", nom: "Synthèse", icone: LayoutDashboard },
  { code: "preuves", nom: "Preuves", icone: HardDrive },
  { code: "analyses", nom: "Analyses", icone: ScanSearch },
  { code: "liens", nom: "Liens", icone: Link2 },
  { code: "chronologie", nom: "Chronologie", icone: CalendarClock },
  { code: "rapport", nom: "Rapport", icone: FileText },
  { code: "journal", nom: "Journal", icone: ScrollText },
  { code: "acces", nom: "Accès", icone: Users },
];
/** Rend vrai si l'action a réussi. */
type Agir = (action: () => Promise<unknown>, succes: string) => Promise<boolean>;

interface Proprietes {
  id: string;
  moi: Moi;
  apres: () => Promise<void>;
  /** Lus dans l'adresse : recharger la page ou revenir en arrière garde le même écran. */
  onglet?: string;
  analyse?: string;
  suivie?: Activite["affaires"][number];
}

export function DossierAffaire({ id, moi, apres, analyse: analyseOuverte, suivie, ...props }: Proprietes) {
  const [affaire, setAffaire] = useState<Affaire>();
  const [erreur, setErreur] = useState<string>();
  const [succes, setSucces] = useState<string>();
  const onglet = onglets.find((o) => o.code === props.onglet)?.code ?? "synthese";
  const aller = (code: Onglet, suite?: string) => {
    window.location.hash = [id, code, suite].filter(Boolean).join("/");
  };
  const [depot, setDepot] = useState(false);
  const [demande, setDemande] = useState<DemandeMotif>();
  const [enExport, setExport] = useState(false);
  const [cites, setCites] = useState<ConstatDate[]>([]);
  const suivi = useAnalyses(id);

  const charger = useCallback(async () => {
    try {
      setAffaire(await appeler<Affaire>("GET", `/affaires/${id}`));
    } catch (e) {
      setErreur((e as Error).message);
    }
  }, [id]);
  useEffect(() => void charger(), [charger]);
  // Un message ne concerne que l'écran où l'action a été faite.
  useEffect(() => {
    setErreur(undefined);
    setSucces(undefined);
  }, [onglet]);

  const agir: Agir = async (action, message) => {
    setErreur(undefined);
    setSucces(undefined);
    // Un échec peut aussi avoir changé le journal, par exemple un incident. L'écran est à jour
    // avant le message : personne n'agit sur un état ancien.
    const actualiser = () => Promise.all([charger(), apres(), suivi.charger()]);
    try {
      const resultat = (await action()) as { avertissement?: string | null } | undefined;
      await actualiser();
      setSucces(message);
      setErreur(resultat?.avertissement ?? undefined);
      return true;
    } catch (e) {
      await actualiser();
      setErreur((e as Error).message);
      return false;
    }
  };

  if (!affaire) return <Erreur message={erreur} />;

  const ouverte = affaire.statut === "ouverte";
  const membre = affaire.membres.some((m) => m.sujet === moi.sujet);
  const peut = (role: Moi["roles"][number]) => ouverte && membre && moi.roles.includes(role);

  const cloturer = () =>
    setDemande({
      question: "Clôturer l'affaire ?",
      consequence: "Aucune preuve ni copie ne pourra plus y être ajoutée. Une affaire ne se rouvre pas.",
      bouton: "Clôturer l'affaire",
      suite: (motif) =>
        void agir(() => appeler("POST", `/affaires/${id}/cloture`, { motif }), "Affaire clôturée."),
    });

  const annuler = (analyse: Analyse) =>
    setDemande({
      question: `Arrêter l'analyse ${nommerOutil(analyse.outil)} ?`,
      consequence:
        "Le moteur s'arrête et ses résultats inachevés sont effacés. La preuve et sa copie ne changent pas. L'annulation est inscrite au journal.",
      bouton: "Arrêter l'analyse",
      refus: "Laisser continuer",
      suite: (motif) =>
        void agir(
          () => appeler("POST", `/analyses/${analyse.id}/annulation`, { motif }),
          "Annulation demandée et inscrite au journal.",
        ),
    });

  const analyserJournaux = (analyse: Analyse, genre: GenreJournaux) =>
    setDemande({
      question:
        genre === "fichier"
          ? "Examiner ce fichier, sans le lancer ?"
          : `Analyser les journaux ${genre === "web" ? "web" : "Windows"} de ce disque ?`,
      consequence: `${genre === "fichier" ? "Il est déposé" : "Ils sont déposés"} dans l'affaire comme une nouvelle preuve, avec ${genre === "fichier" ? "son" : "leur"} empreinte et le lien vers le disque. ${
        genre === "fichier"
          ? "YARA, capa et FLOSS l'étudient ensuite."
          : genre === "web"
          ? "Chaque requête reçue par le serveur est ensuite relevée, avec les indices d'attaque."
          : "Hayabusa y cherche des traces d'attaque, puis Plaso date tous les événements."
      }`,
      bouton: "Déposer et analyser",
      suite: (motif) =>
        void agir(async () => {
          const depot = await appeler<{ id: string; avertissement: string | null }>(
            "POST",
            `/analyses/${analyse.id}/journaux`,
            { motif, genre },
          );
          const copie = await appeler<{ id: string }>("POST", `/preuves/${depot.id}/copies`, { motif });
          for (const outil of genre === "fichier" ? ["programme"] : genre === "web" ? ["web"] : ["hayabusa", "plaso"])
            await appeler("POST", "/analyses", { copie_id: copie.id, outil, motif });
          return depot;
        }, genre === "fichier"
          ? "Fichier déposé dans l'affaire. Son examen est demandé."
          : genre === "web"
          ? "Journaux déposés dans l'affaire. Leur analyse est demandée."
          : "Journaux déposés dans l'affaire. Leurs deux analyses sont demandées."),
    });

  const extraireFichier: ExtraireFichier = (analyse, constat) =>
    setDemande({
      question: "Extraire ce fichier du disque ?",
      consequence: `« ${constat.donnees.chemin} » est sorti de la copie de travail, sans être lancé. L'image est d'abord relue en entier. Vous pourrez ensuite l'examiner.${
        constat.donnees.efface ? " Il est effacé : son contenu peut être celui d'un autre fichier." : ""
      }`,
      bouton: "Extraire le fichier",
      suite: (motif) =>
        void agir(
          () => appeler("POST", `/analyses/${analyse.id}/fichiers`, { numero: constat.numero, motif }),
          "Extraction demandée. Son avancement est dans l'onglet Analyses.",
        ),
    });

  const donnerAvis = (lien: Lien, decision: Decision) =>
    setDemande({
      question: `${decision === "confirme" ? "Confirmer" : "Rejeter"} le lien « ${lien.valeur} » ?`,
      consequence:
        "Votre avis et son motif sont inscrits au journal. Vous pourrez en donner un autre : le dernier compte, et tous restent lisibles.",
      bouton: decision === "confirme" ? "Confirmer le lien" : "Rejeter le lien",
      suite: (motif) =>
        void agir(
          () =>
            appeler("POST", "/liens/avis", {
              affaire_id: id,
              genre: lien.genre,
              valeur: lien.valeur,
              sha256: lien.sha256,
              decision,
              motif,
            }),
          "Avis inscrit au journal.",
        ),
    });

  const exporter = () =>
    setDemande({
      question: "Exporter l'affaire ?",
      consequence:
        "L'archive contient la fiche, le journal, les empreintes et les constats, mais pas les preuves. Elle quitte la plateforme : gardez-la sur un support protégé. L'export est inscrit au journal.",
      bouton: "Créer l'archive",
      suite: (motif) =>
        void (async () => {
          setExport(true);
          await agir(
            () => telecharger("/exports", { affaire_id: id, motif }),
            "Archive téléchargée. Son empreinte est inscrite au journal.",
          );
          setExport(false);
        })(),
    });

  const retirer = (phrase: Phrase) =>
    setDemande({
      question: "Retirer cette phrase du rapport ?",
      consequence: `« ${phrase.texte} » La phrase et son retrait restent au journal.`,
      bouton: "Retirer la phrase",
      suite: (motif) =>
        void agir(
          () => appeler("POST", `/rapport/phrases/${phrase.id}/retrait`, { affaire_id: id, motif }),
          "Phrase retirée du rapport.",
        ),
    });

  const validerRapport = () =>
    setDemande({
      question: "Valider le rapport ?",
      consequence:
        "Le rapport est figé et numéroté, et son empreinte est inscrite au journal. Pour le corriger ensuite, il faudra en valider un nouveau.",
      bouton: "Valider le rapport",
      suite: (motif) =>
        void agir(
          () => appeler("POST", "/rapport/validation", { affaire_id: id, motif }),
          "Rapport validé. Son empreinte est inscrite au journal.",
        ),
    });

  const analyste = peut("analyste");
  const comptes: Partial<Record<Onglet, number>> = {
    preuves: affaire.preuves.length,
    analyses: suivi.analyses.length,
    acces: affaire.membres.length,
  };
  return (
    <Citations.Provider value={analyste ? { constats: cites, changer: setCites } : undefined}>
    <article>
      {demande && <DialogueMotif demande={demande} fermer={() => setDemande(undefined)} />}
      <header className="titre">
        <div>
          <h1>{affaire.intitule}</h1>
          <p>
            {affaire.reference}, ouverte le {formaterDate(affaire.creee_le)} par{" "}
            {affaire.responsable}
            {!ouverte && <strong>. Affaire clôturée.</strong>}
          </p>
        </div>
        <div className="boutons">
          {membre && (moi.roles.includes("analyste") || moi.roles.includes("responsable")) && (
            <button className="discret" disabled={enExport} onClick={exporter}>
              {enExport ? "Création de l'archive…" : "Exporter l'affaire"}
            </button>
          )}
          {peut("responsable") && (
            <button className="discret" onClick={cloturer}>
              Clôturer l'affaire
            </button>
          )}
        </div>
      </header>

      <div className="onglets" role="tablist">
        {onglets.map(({ code, nom, icone }) => (
          <button key={code} role="tab" aria-selected={onglet === code} onClick={() => aller(code)}>
            <Icone de={icone} />
            {nom}
            {comptes[code] ? <small>{comptes[code]}</small> : null}
          </button>
        ))}
      </div>

      <div aria-live="polite">
        <Erreur message={erreur} />
        {succes && <p className="succes">{succes}</p>}
      </div>

      {onglet === "synthese" && (
        <Synthese affaire={affaire} analyses={suivi.analyses} suivie={suivie} aller={aller} />
      )}
      {onglet === "preuves" &&
        (depot ? (
          <Depot
            affaire={id}
            fermer={() => setDepot(false)}
            termine={async (avertissement) => {
              setDepot(false);
              setSucces("Preuve déposée, relue et inscrite au journal.");
              setErreur(avertissement ?? undefined);
              await Promise.all([charger(), apres()]);
            }}
          />
        ) : (
          <>
            {peut("gardien") && (
              <button
                onClick={() => {
                  setDepot(true);
                  // Le succès du dépôt précédent ferait croire celui-ci terminé.
                  setErreur(undefined);
                  setSucces(undefined);
                }}
              >
                Déposer une preuve
              </button>
            )}
            {affaire.preuves.length === 0 && (
              <p className="vide">
                Aucune preuve dans cette affaire.
                {!peut("gardien") && " Seul un gardien membre de l'affaire peut en déposer."}
              </p>
            )}
            {affaire.preuves.map((p) => (
              <FichePreuve
                key={p.id}
                preuve={p}
                origine={affaire.preuves.find((o) => o.id === p.origine_id)}
                copies={affaire.copies.filter((c) => c.preuve_id === p.id && !c.detruite_le)}
                verifiable={membre && moi.roles.includes("gardien")}
                copiable={peut("analyste")}
                analysees={
                  new Set(
                    suivi.analyses.filter((a) => !a.finie_le).map((a) => `${a.copie_id} ${a.outil}`),
                  )
                }
                agir={agir}
                demander={setDemande}
              />
            ))}
          </>
        ))}
      {onglet === "analyses" && (
        <Analyses
          analyses={suivi.analyses}
          preuves={affaire.preuves}
          erreur={suivi.erreur}
          annuler={peut("analyste") ? annuler : undefined}
          analyserJournaux={peut("analyste") ? analyserJournaux : undefined}
          extraireFichier={peut("analyste") ? extraireFichier : undefined}
          ouverte={analyseOuverte}
          ouvrir={(analyse) => aller("analyses", analyse)}
        />
      )}
      {onglet === "liens" && (
        <Liens
          affaire={id}
          preuves={affaire.preuves}
          version={affaire}
          donner={peut("analyste") ? donnerAvis : undefined}
        />
      )}
      {onglet === "chronologie" && <Chronologie affaire={id} preuves={affaire.preuves} />}
      {onglet === "rapport" && (
        <Rapport
          affaire={id}
          preuves={affaire.preuves}
          version={affaire}
          ajouter={
            analyste
              ? (texte, nature) =>
                  agir(async () => {
                    await appeler("POST", "/rapport/phrases", {
                      affaire_id: id,
                      nature,
                      texte,
                      constats: cites.map(({ analyse_id, numero }) => ({ analyse_id, numero })),
                    });
                    setCites([]);
                  }, "Phrase ajoutée au rapport et inscrite au journal.")
              : undefined
          }
          retirer={analyste ? retirer : undefined}
          valider={peut("responsable") ? validerRapport : undefined}
          lireBrouillon={() =>
            void agir(() => telecharger(`/rapport/brouillon?affaire=${id}`), "Brouillon téléchargé.")
          }
          lireValide={(r) =>
            void agir(
              () => telecharger(`/rapport/valides/${r.id}`),
              `Rapport n° ${r.numero} téléchargé. Son empreinte est celle du journal.`,
            )
          }
        />
      )}
      {onglet === "journal" && <Journal affaire={affaire} />}
      {onglet === "acces" && <Acces affaire={affaire} moi={moi} modifiable={peut("responsable")} agir={agir} />}
      {cites.length > 0 && onglet !== "rapport" && (
        <div className="panier" role="status">
          {cites.length} {cites.length > 1 ? "constats choisis" : "constat choisi"} pour le rapport.
          <button onClick={() => aller("rapport")}>Écrire la phrase</button>
          <button className="discret" onClick={() => setCites([])}>
            Abandonner ce choix
          </button>
        </div>
      )}
    </article>
    </Citations.Provider>
  );
}

function FichePreuve(props: {
  preuve: Preuve;
  origine?: Preuve;
  copies: Copie[];
  verifiable: boolean;
  copiable: boolean;
  analysees: Set<string>;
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
    <section className="etiquette" aria-label={p.nom}>
      <h2>{p.nom}</h2>
      <p>
        {p.nature}, {formaterTaille(p.taille)}
      </p>
      <Empreinte sha256={p.sha256} />
      <dl>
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
      {copies.length > 0 && (
        <ul className="copies">
          {copies.map((c) => (
            <li key={c.id}>
              <span>
                Copie de travail du {formaterDate(c.creee_le)}
                <code>{c.emplacement}</code>
              </span>
              {props.copiable && (
                <span className="boutons">
                  {adaptees.length === 0 && <span>Aucune analyse pour ce type de fichier.</span>}
                  {adaptees.map((outil) =>
                    props.analysees.has(`${c.id} ${outil}`) ? (
                      <span key={outil} role="status">
                        {nommerOutil(outil)} : analyse en cours
                      </span>
                    ) : (
                      <button
                        key={outil}
                        className="discret"
                        disabled={!!enCours}
                        onClick={() => analyser(c, outil)}
                      >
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
      )}
      <div className="boutons">
        {props.verifiable && (
          <button className="discret" disabled={!!enCours} onClick={verifier}>
            Vérifier l'original
          </button>
        )}
        {props.copiable && (
          <button className="discret" disabled={!!enCours} onClick={copier}>
            Créer une copie de travail
          </button>
        )}
        {props.copiable && !p.origine_id && (
          <button className="discret" disabled={!!enCours} onClick={regler}>
            Déclarer un décalage d'horloge
          </button>
        )}
        {enCours && <span role="status">{enCours}</span>}
      </div>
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

function Depot(props: {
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
      <h2>Déposer une preuve</h2>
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

/** Ce que l'entrée concerne : une personne, une preuve, ou un fichier refusé. */
function objet(e: Entree, preuves: Map<string, string>): string | undefined {
  if (e.preuve_id) return preuves.get(e.preuve_id);
  if (e.action.startsWith("lien_")) return String(e.details.valeur);
  if (e.action.startsWith("membre_")) return `${e.details.nom} (${e.details.identifiant})`;
  if (e.action === "incident_empreinte") return String(e.details.nom);
}

function Journal({ affaire }: { affaire: Affaire }) {
  const [entrees, setEntrees] = useState<Entree[]>();
  const [erreur, setErreur] = useState<string>();
  useEffect(() => {
    appeler<Entree[]>("GET", `/affaires/${affaire.id}/historique`)
      .then(setEntrees)
      .catch((e: Error) => setErreur(e.message));
  }, [affaire]);

  const noms = new Map(affaire.preuves.map((p) => [p.id, p.nom]));
  return (
    <>
      <Erreur message={erreur} />
      <ol className="chaine">
        {entrees?.map((e) => (
          <li key={e.sequence} className={e.action.startsWith("incident") ? "incident" : undefined}>
            <time dateTime={e.date_utc}>{formaterDate(e.date_utc)}</time>
            <div>
              <strong>{nommerAction(e.action)}</strong>
              {objet(e, noms) && <span> : {objet(e, noms)}</span>}
              <p>{e.motif}</p>
              {e.action === "analyse_finie" && (
                <p>
                  {nommerVersion(String(e.details.outil), e.details.version)}, état :{" "}
                  {nommerEtat(String(e.details.etat))}
                </p>
              )}
              {e.action === "horloge_declaree" && (
                <p>
                  Horloge {formaterAvance(Number(e.details.avance_s))}, auparavant{" "}
                  {formaterAvance(Number(e.details.avance_precedente_s))}
                </p>
              )}
              {e.action === "analyse_demandee" && !!e.details.objet && (
                <p>Fichier demandé : {String(e.details.objet)}</p>
              )}
              {e.action === "preuve_deposee" && !!e.details.origine_id && (
                <p>Extraite de {noms.get(String(e.details.origine_id))}</p>
              )}
              {["affaire_exportee", "rapport_valide"].includes(e.action) && (
                <Empreinte sha256={String(e.details.sha256)} />
              )}
              {e.action === "analyse_finie" && !!e.details.sha256_manifeste && (
                <Empreinte sha256={String(e.details.sha256_manifeste)} />
              )}
              {e.action === "incident_empreinte" && (
                <dl className="ecart">
                  <dt>Fournie</dt>
                  <dd><Empreinte sha256={String(e.details.sha256_attendu)} /></dd>
                  <dt>Calculée</dt>
                  <dd><Empreinte sha256={String(e.details.sha256_calcule)} /></dd>
                </dl>
              )}
              <small title={e.acteur}>{e.acteur.split(" (")[0]}</small>
            </div>
            <code title={`Empreinte de l'entrée ${e.sequence} : ${e.empreinte}`}>
              {e.empreinte.slice(0, 8)}
            </code>
          </li>
        ))}
      </ol>
    </>
  );
}

function Acces(props: { affaire: Affaire; moi: Moi; modifiable: boolean; agir: Agir }) {
  const { affaire, modifiable, agir } = props;
  const [connus, setConnus] = useState<Personne[]>([]);
  useEffect(() => {
    if (modifiable)
      appeler<Personne[]>("GET", "/utilisateurs").then(setConnus, () => setConnus([]));
  }, [modifiable]);

  const candidats = connus.filter((c) => !affaire.membres.some((m) => m.sujet === c.sujet));
  async function ajouter(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    const corps = valeurs(e.currentTarget);
    await agir(() => appeler("POST", `/affaires/${affaire.id}/membres`, corps), "Accès donné.");
  }

  return (
    <>
      <ul className="membres">
        {affaire.membres.map((m) => (
          <li key={m.sujet}>
            <span>
              {m.nom} <small>{m.identifiant}</small>
            </span>
            {modifiable && m.sujet !== props.moi.sujet && (
              <button
                className="discret"
                onClick={() =>
                  agir(
                    () => appeler("DELETE", `/affaires/${affaire.id}/membres/${encodeURIComponent(m.sujet)}`),
                    "Accès retiré.",
                  )
                }
              >
                Retirer l'accès
              </button>
            )}
          </li>
        ))}
      </ul>
      {modifiable &&
        (candidats.length > 0 ? (
          <form className="ligne" onSubmit={ajouter}>
            <label>
              Personne{" "}
              <select name="sujet">
                {candidats.map((c) => (
                  <option key={c.sujet} value={c.sujet}>
                    {c.nom} ({c.identifiant})
                  </option>
                ))}
              </select>
            </label>
            <button>Donner accès</button>
          </form>
        ) : (
          <p className="aide">
            Personne d'autre à ajouter. Une personne apparaît ici après sa première connexion.
          </p>
        ))}
    </>
  );
}
