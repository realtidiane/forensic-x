import {
  ArrowRight, Copy, FileCheck, HardDrive, Link2, type LucideIcon, PenLine, ScanSearch,
} from "lucide-react";
import { type ReactNode, useEffect, useState } from "react";
import { dernieres, type Source } from "./Analyses";
import { Bande } from "./Bande";
import { BarreGravites, compterGraves, Icone, Panneau, Titre, Volet } from "./composants";
import { formaterDate, nommerAction } from "./format";
import {
  type Activite, type Affaire, type Analyse, appeler, type Entree, type Phrase, type RapportValide,
} from "./service";

export type Onglet =
  | "synthese" | "preuves" | "analyses" | Source | "recherche" | "chronologie" | "liens" | "pistes" | "rapport" | "journal" | "acces";

const pluriel = (n: number, un: string, plusieurs: string) => `${n.toLocaleString("fr")} ${n > 1 ? plusieurs : un}`;

/** Où en est l'affaire, de la preuve au rapport, et ce qui reste à faire. */
export function Synthese(props: {
  affaire: Affaire;
  analyses: Analyse[];
  suivie?: Activite["affaires"][number];
  aller: (onglet: Onglet, suite?: string) => void;
  actions: ReactNode;
}) {
  const { affaire, analyses, suivie, aller } = props;
  const [journal, setJournal] = useState<Entree[]>();
  const [liens, setLiens] = useState<{ confirmes: number; attente: number }>();
  const [rapport, setRapport] = useState<{ phrases: Phrase[]; valides: RapportValide[] }>();
  const finies = analyses.filter((a) => a.constats).length;
  useEffect(() => {
    let actuel = true;
    // Un service arrêté vide un panneau ; les autres restent lisibles, et chaque onglet dit l'erreur.
    const lire = <T,>(chemin: string, recevoir: (r: T) => void) =>
      void appeler<T>("GET", chemin).then((r) => actuel && recevoir(r), () => undefined);
    lire<Entree[]>(`/affaires/${affaire.id}/historique`, setJournal);
    lire<{ total: number; confirmes: number }>(`/liens?affaire=${affaire.id}&avis=aucun`, (r) =>
      setLiens({ confirmes: r.confirmes, attente: r.total }),
    );
    lire<{ phrases: Phrase[]; valides: RapportValide[] }>(`/rapport?affaire=${affaire.id}`, setRapport);
    return () => {
      actuel = false;
    };
  }, [affaire, finies]);

  const copies = affaire.copies.filter((c) => !c.detruite_le).length;
  const etapes: [string, number | undefined, LucideIcon, Onglet][] = [
    ["Preuves", affaire.preuves.length, HardDrive, "preuves"],
    ["Copies de travail", copies, Copy, "preuves"],
    ["Analyses finies", finies, ScanSearch, "analyses"],
    ["Liens confirmés", liens?.confirmes, Link2, "liens"],
    ["Phrases du rapport", rapport?.phrases.length, PenLine, "rapport"],
    ["Rapports validés", rapport?.valides.length, FileCheck, "rapport"],
  ];

  const analysees = new Set(analyses.filter((a) => a.etat !== "annulee").map((a) => a.preuve_id));
  const vierges = affaire.preuves.filter((p) => !analysees.has(p.id)).length;
  const nomDe = (id: string) => affaire.preuves.find((p) => p.id === id)?.nom ?? "ce disque";
  const graves = compterGraves(suivie?.alertes);
  // Des journaux sortis d'un disque, dont aucune preuve tirée de lui n'a encore lu le contenu.
  const extraits = dernieres(analyses).filter((a) => a.outil === "sleuthkit");
  const lus = (disque: string, outils: string[]) => {
    const tirees = new Set(affaire.preuves.filter((p) => p.origine_id === disque).map((p) => p.id));
    return analyses.some((a) => tirees.has(a.preuve_id) && outils.includes(a.outil) && a.etat !== "annulee");
  };
  /** Le texte, l'écran où agir, et s'il s'agit d'un échec. */
  const taches: [string, string, boolean?][] = [];
  if (affaire.statut === "ouverte") {
    if (affaire.preuves.length === 0) taches.push(["Déposer une première preuve", "preuves"]);
    if (suivie?.echouees)
      taches.push([`Reprendre ${pluriel(suivie.echouees, "analyse en échec", "analyses en échec")}`, "analyses", true]);
    if (vierges) taches.push([`Analyser ${pluriel(vierges, "preuve", "preuves")}`, "preuves"]);
    for (const a of extraits) {
      const { journal_windows = 0, journal_web = 0 } = a.constats ?? {};
      if (journal_windows && !lus(a.preuve_id, ["hayabusa", "plaso"]))
        taches.push([
          `Analyser ${pluriel(journal_windows, "journal Windows sorti", "journaux Windows sortis")} de ${nomDe(a.preuve_id)}`,
          `disque/${a.id}`,
        ]);
      if (journal_web && !lus(a.preuve_id, ["web"]))
        taches.push([
          `Analyser ${pluriel(journal_web, "journal web sorti", "journaux web sortis")} de ${nomDe(a.preuve_id)}`,
          `disque/${a.id}`,
        ]);
    }
    if (graves) taches.push([`Examiner ${pluriel(graves, "alerte grave", "alertes graves")}`, "analyses"]);
    if (liens?.attente)
      taches.push([`Donner un avis sur ${pluriel(liens.attente, "lien proposé", "liens proposés")}`, "liens"]);
    if (liens?.confirmes && rapport?.phrases.length === 0)
      taches.push(["Écrire la première phrase du rapport", "rapport"]);
    if (rapport?.phrases.length && rapport.valides.length === 0)
      taches.push(["Faire valider le rapport par un responsable", "rapport"]);
  }

  return (
    <>
      <Titre nom={affaire.intitule} actions={props.actions}>
        <span className="mono preuve">{affaire.reference}</span>, ouverte le {formaterDate(affaire.creee_le)} par{" "}
        {affaire.responsable}
        {affaire.statut === "cloturee" && <strong>. Affaire clôturée.</strong>}
      </Titre>
      <ol className="parcours" aria-label="Étapes de l'affaire">
        {etapes.map(([nom, valeur, icone, onglet]) => (
          <li key={nom} className={valeur ? "fait" : undefined}>
            <button onClick={() => aller(onglet)}>
              <Icone de={icone} />
              <strong>{valeur?.toLocaleString("fr") ?? "…"}</strong>
              <small>{nom}</small>
            </button>
          </li>
        ))}
      </ol>
      <Panneau
        titre="Bande de temps"
        action={
          <button className="nu" onClick={() => aller("chronologie")}>
            Lire la chronologie
            <Icone de={ArrowRight} />
          </button>
        }
      >
        {finies === 0 && (
          <p className="aide">
            Elle se dessine après la première analyse : chaque outil y pose ses constats datés.
          </p>
        )}
        <Bande affaire={affaire.id} version={`${finies} ${affaire.preuves.map((p) => p.avance_s)}`} />
      </Panneau>
      <div className="grille">
        <Volet titre="À faire">
          {taches.length === 0 ? (
            <p className="aide">Rien en attente dans cette affaire.</p>
          ) : (
            <ul className="rangs">
              {taches.map(([texte, onglet, incident]) => (
                <li key={texte} className={incident ? "incident" : undefined}>
                  <a href={`#${affaire.id}/${onglet}`}>
                    <span>{texte}</span>
                    <Icone de={ArrowRight} />
                  </a>
                </li>
              ))}
            </ul>
          )}
          {suivie && Object.keys(suivie.alertes).length > 0 && (
            <>
              <h3 className="sous-titre">Alertes par gravité</h3>
              <BarreGravites gravites={suivie.alertes} legende />
            </>
          )}
        </Volet>
        <Volet titre="Derniers gestes inscrits">
          <ol className="chaine courte">
            {journal
              ?.slice(-6)
              .reverse()
              .map((e) => (
                <li key={e.sequence} className={e.action.startsWith("incident") ? "incident" : undefined}>
                  <div>
                    <strong>{nommerAction(e.action)}</strong>
                    <br />
                    <time dateTime={e.date_utc}>{formaterDate(e.date_utc)}</time>
                    <small>, {e.acteur.split(" (")[0]}</small>
                  </div>
                </li>
              ))}
          </ol>
        </Volet>
      </div>
    </>
  );
}
