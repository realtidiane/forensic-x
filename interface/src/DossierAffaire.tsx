import {
  Archive, Bug, ChartGantt, Database, Download, FileText, FolderOpen, HardDrive, History, LayoutDashboard, Mail,
  ListChecks, type LucideIcon, MemoryStick, Microscope,
  Network, ScanSearch, ScrollText, Search, Users, Waypoints,
} from "lucide-react";
import { useCallback, useEffect, useState } from "react";
import { createPortal } from "react-dom";
import { Acces } from "./Acces";
import {
  Analyses, dernieres, type ExtraireFichier, type GenreJournaux, nommerOutil, ResultatsDeSource, sources,
  type Source, useAnalyses,
} from "./Analyses";
import { Chronologie } from "./Chronologie";
import { Attente, type DemandeMotif, DialogueMotif, Erreur, Icone } from "./composants";
import { Enquete } from "./Enquete";
import { EnTete } from "./EnTete";
import { Feuille } from "./Feuille";
import { Journal } from "./Journal";
import { Liens } from "./Liens";
import { Pistes } from "./Pistes";
import { type Agir, Depot, Preuves } from "./Preuves";
import { Citations, NouvellePhrase } from "./Rapport";
import { Recherche } from "./Recherche";
import { type Onglet, Synthese } from "./Synthese";
import {
  type Activite, type Affaire, type Analyse, appeler, type ConstatDate, type Decision, type Lien, type Moi,
  type Nature, type Phrase, telecharger,
} from "./service";

interface Rubrique {
  code: Onglet;
  nom: string;
  icone: LucideIcon;
}
const etapes: Rubrique[] = [
  { code: "preuves", nom: "Preuves", icone: HardDrive },
  { code: "comprendre", nom: "Investigation", icone: Microscope },
  { code: "rapport", nom: "Rapport", icone: FileText },
];
const travail: Rubrique[] = [
  { code: "synthese", nom: "Synthèse", icone: LayoutDashboard },
  { code: "analyses", nom: "Analyses", icone: ScanSearch },
];
const parSource: Rubrique[] = [
  { code: "memoire", nom: "Mémoire", icone: MemoryStick },
  { code: "disque", nom: "Disque", icone: Database },
  { code: "documents", nom: "Documents", icone: Mail },
  { code: "reseau", nom: "Réseau", icone: Network },
  { code: "journaux", nom: "Journaux", icone: ScrollText },
  { code: "programmes", nom: "Programmes", icone: Bug },
];
const enquete: Rubrique[] = [
  { code: "recherche", nom: "Recherche", icone: Search },
  { code: "chronologie", nom: "Chronologie", icone: ChartGantt },
  { code: "liens", nom: "Liens", icone: Waypoints },
  { code: "pistes", nom: "Pistes", icone: ListChecks },
];
const suivis: Rubrique[] = [
  { code: "journal", nom: "Journal", icone: History },
  { code: "acces", nom: "Accès", icone: Users },
];
/** Une source ou une question à la fois, avec tous les filtres. Les trois étapes suffisent d'ordinaire. */
const detaillees = [...travail, ...parSource, ...enquete];
/** Les écrans d'une affaire, dans l'ordre où l'on s'en sert. */
export const onglets = [...etapes, ...detaillees, ...suivis];

interface Proprietes {
  id: string;
  moi: Moi;
  apres: () => Promise<void>;
  /** Lus dans l'adresse : recharger la page ou revenir en arrière garde le même écran. */
  onglet?: string;
  analyse?: string;
  /** Ce que l'écran précise encore, après l'analyse ou la vue. */
  reste?: string;
  suivie?: Activite["affaires"][number];
  /** La place du menu où l'affaire range ses rubriques. */
  menu: HTMLElement | null;
}

export function DossierAffaire({ id, moi, apres, analyse: suite, suivie, menu, ...props }: Proprietes) {
  const [affaire, setAffaire] = useState<Affaire>();
  const [erreur, setErreur] = useState<string>();
  const [succes, setSucces] = useState<string>();
  const demandee = onglets.find((o) => o.code === props.onglet)?.code;
  const aller = (code: Onglet, suite?: string) => {
    window.location.hash = [id, code, suite].filter(Boolean).join("/");
  };
  const [depot, setDepot] = useState(false);
  const [demande, setDemande] = useState<DemandeMotif>();
  const [enExport, setExport] = useState(false);
  const [ouvertes, setOuvertes] = useState(false);
  const [cites, setCites] = useState<ConstatDate[]>([]);
  const suivi = useAnalyses(id);
  // Sans écran dans l'adresse, l'affaire s'ouvre là où il y a quelque chose à faire.
  const onglet = demandee ?? (suivi.analyses.some((a) => a.constats) ? "comprendre" : "preuves");
  useEffect(() => {
    if (!demandee && suivi.lues) window.location.replace(`#${id}/${onglet}`);
  }, [demandee, suivi.lues, id, onglet]);

  const charger = useCallback(async () => {
    try {
      setAffaire(await appeler<Affaire>("GET", `/affaires/${id}`));
    } catch (e) {
      setErreur((e as Error).message);
    }
  }, [id]);
  useEffect(() => void charger(), [charger]);
  // Le menu montre toujours l'écran où l'on est.
  const detaillee = detaillees.some((o) => o.code === demandee);
  useEffect(() => setOuvertes(detaillee), [detaillee]);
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

  if (!affaire || !demandee) return erreur ? <Erreur message={erreur} /> : <Attente />;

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
          : genre === "documents"
          ? "Lire les courriels et les documents de ce disque ?"
          : `Analyser les journaux ${genre === "web" ? "web" : "Windows"} de ce disque ?`,
      consequence: `${genre === "fichier" ? "Il est déposé" : "Ils sont déposés"} dans l'affaire comme une nouvelle preuve, avec ${genre === "fichier" ? "son" : "leur"} empreinte et le lien vers le disque. ${
        genre === "fichier"
          ? "YARA, capa et FLOSS l'étudient ensuite."
          : genre === "documents"
          ? "Messageries, documents, images et traces d'ouverture sont ensuite lus, effacés compris."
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
          for (const outil of genre === "fichier" ? ["programme"] : genre === "documents" ? ["documents"] : genre === "web" ? ["web"] : ["hayabusa", "plaso"])
            await appeler("POST", "/analyses", { copie_id: copie.id, outil, motif });
          return depot;
        }, genre === "fichier"
          ? "Fichier déposé dans l'affaire. Son examen est demandé."
          : genre === "documents"
          ? "Courriels et documents déposés dans l'affaire. Leur lecture est demandée."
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
          "Extraction demandée. Elle est dans la liste des analyses.",
        ),
    });

  const donnerAvis = (lien: Lien, decision: Decision) =>
    setDemande({
      question: `${decision === "confirme" ? "Confirmer" : "Rejeter"} le lien «\u00a0${lien.noms.join(", ") || lien.valeur}\u00a0»\u00a0?`,
      consequence: `${lien.noms.length ? `Empreinte ${lien.valeur.replace("sha256", "SHA-256")}. ` : ""}Votre avis et son motif sont inscrits au journal. Vous pourrez en donner un autre\u00a0: le dernier compte, et tous restent lisibles.`,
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
  const ajouterPhrase = analyste
    ? (texte: string, nature: Nature) =>
        agir(async () => {
          await appeler("POST", "/rapport/phrases", {
            affaire_id: id,
            nature,
            texte,
            constats: cites.map(({ analyse_id, numero }) => ({ analyse_id, numero })),
          });
          setCites([]);
        }, "Phrase ajoutée au rapport et inscrite au journal.")
    : undefined;
  const exportable = membre && (moi.roles.includes("analyste") || moi.roles.includes("responsable"));
  const actives = suivi.analyses.filter((a) => !a.finie_le).length;
  const comptes: Partial<Record<Onglet, number>> = {
    analyses: suivi.analyses.length,
  };
  const marque = (code: Onglet) => {
    if (code === "analyses" && actives) return <b className="vif">{actives} en cours</b>;
    if (code in sources) return <EtatDeSource analyses={suivi.analyses} source={code as Source} />;
    return comptes[code] ? <b>{comptes[code]}</b> : null;
  };
  const rubrique = ({ code, nom, icone }: Rubrique) => (
    <a key={code} href={`#${id}/${code}`} data-nom={nom} aria-current={onglet === code ? "page" : undefined}>
      <Icone de={icone} />
      <span className="nom">{nom}</span>
      {marque(code)}
    </a>
  );
  const outilsDeLecture = {
    analyses: suivi.analyses,
    preuves: affaire.preuves,
    erreur: suivi.erreur,
    annuler: analyste ? annuler : undefined,
    analyserJournaux: analyste ? analyserJournaux : undefined,
    extraireFichier: analyste ? extraireFichier : undefined,
    ouverte: suite,
  };
  return (
    <Citations.Provider value={analyste ? { constats: cites, changer: setCites } : undefined}>
      {menu &&
        createPortal(
          <nav aria-label="Affaire ouverte">
            <a className="ouverte" href={`#${id}`} data-nom={`${affaire.reference}, ${affaire.intitule}`}>
              <Icone de={FolderOpen} />
              <span className="mono">{affaire.reference}</span>
              <strong>{affaire.intitule}</strong>
            </a>
            <details className="detaillees" open={ouvertes}>
              {/* L'état commande seul l'ouverture : une actualisation au même instant ne la perd pas. */}
              <summary
                data-nom="Vues détaillées"
                onClick={(e) => {
                  e.preventDefault();
                  setOuvertes(!ouvertes);
                }}
              >
                Vues détaillées
              </summary>
              {travail.map(rubrique)}
              <h2>Résultats par source</h2>
              {parSource.map(rubrique)}
              <h2>Recoupements</h2>
              {enquete.map(rubrique)}
            </details>
          </nav>,
          menu,
        )}
      <EnTete
        affaire={affaire}
        analyses={suivi.analyses}
        pret={suivi.lues}
        suivie={suivie}
        ecran={onglet}
        actions={
          <>
            {suivis.map(({ code, nom, icone }) => (
              <a key={code} href={`#${id}/${code}`} aria-current={onglet === code ? "page" : undefined}>
                <Icone de={icone} />
                {nom}
              </a>
            ))}
            {exportable && (
              <button className="nu" disabled={enExport} onClick={exporter}>
                <Icone de={Download} />
                {enExport ? "Création de l'archive…" : "Exporter l'affaire"}
              </button>
            )}
            {peut("responsable") && (
              <button className="nu" onClick={cloturer}>
                <Icone de={Archive} />
                Clôturer l'affaire
              </button>
            )}
          </>
        }
      />
      <article className="vue" key={onglet}>
        {demande && <DialogueMotif demande={demande} fermer={() => setDemande(undefined)} />}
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
                aller("preuves");
                setSucces("Preuve déposée, relue et inscrite au journal.");
                setErreur(avertissement ?? undefined);
                await Promise.all([charger(), apres()]);
              }}
            />
          ) : (
            <Preuves
              affaire={affaire}
              analyses={suivi.analyses}
              choisie={suite}
              deposer={
                peut("gardien")
                  ? () => {
                      setDepot(true);
                      // Le succès du dépôt précédent ferait croire celui-ci terminé.
                      setErreur(undefined);
                      setSucces(undefined);
                    }
                  : undefined
              }
              verifiable={membre && moi.roles.includes("gardien")}
              copiable={analyste}
              agir={agir}
              demander={setDemande}
            />
          ))}
        {onglet === "comprendre" && (
          <Enquete
            affaire={affaire}
            analyses={suivi.analyses}
            vue={suite}
            choisie={props.reste}
            donner={analyste ? donnerAvis : undefined}
            tiroir={
              ajouterPhrase &&
              cites.length > 0 && (
                <NouvellePhrase
                  affaire={id}
                  ajouter={ajouterPhrase}
                  noms={new Map(affaire.preuves.map((p) => [p.id, p.nom]))}
                />
              )
            }
          />
        )}
        {onglet === "analyses" && (
          <Analyses {...outilsDeLecture} ouvrir={(analyse) => aller("analyses", analyse)} />
        )}
        {onglet in sources && (
          <ResultatsDeSource
            {...outilsDeLecture}
            source={onglet as Source}
            nom={onglets.find((o) => o.code === onglet)?.nom ?? ""}
            ouvrir={(analyse) => aller(onglet, analyse)}
          />
        )}
        {onglet === "liens" && (
          <Liens
            affaire={id}
            preuves={affaire.preuves}
            version={affaire}
            analysees={new Set(suivi.analyses.filter((a) => a.constats).map((a) => a.preuve_id)).size}
            donner={analyste ? donnerAvis : undefined}
          />
        )}
        {onglet === "pistes" && <Pistes affaire={id} preuves={affaire.preuves} version={affaire} />}
        {onglet === "recherche" && <Recherche affaire={id} preuves={affaire.preuves} />}
        {onglet === "chronologie" && <Chronologie affaire={id} preuves={affaire.preuves} />}
        {onglet === "rapport" && (
          <Feuille
            affaire={affaire}
            ajouter={ajouterPhrase}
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
        {cites.length > 0 && onglet !== "rapport" && onglet !== "comprendre" && (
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

/** Ce que dit le menu d'une source : ce qui tourne, ce qui a échoué, ou combien de constats. */
function EtatDeSource({ analyses, source }: { analyses: Analyse[]; source: Source }) {
  const siennes = dernieres(analyses.filter((a) => sources[source].outils.includes(a.outil)));
  if (siennes.some((a) => !a.finie_le)) return <b className="vif">en cours</b>;
  if (siennes.some((a) => a.etat === "echouee")) return <b className="incident">échec</b>;
  const total = siennes.reduce(
    (somme, a) => somme + Object.values(a.constats ?? {}).reduce((x, y) => x + y, 0),
    0,
  );
  return total ? <b>{total.toLocaleString("fr")}</b> : null;
}
