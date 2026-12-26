import {
  ArrowRight, Copy, FileCheck, HardDrive, Link2, type LucideIcon, PenLine, ScanSearch,
} from "lucide-react";
import { useEffect, useState } from "react";
import type { Source } from "./Analyses";
import { Bande } from "./Bande";
import { BarreGravites, Icone, Panneau, Titre, Volet } from "./composants";
import { formaterDate, nommerAction } from "./format";
import {
  type Activite, type Affaire, type Analyse, appeler, type Entree, type Phrase, type RapportValide,
} from "./service";
import { tachesDeLAffaire } from "./taches";

export type Onglet =
  | "comprendre" | "synthese" | "preuves" | "analyses" | Source | "recherche" | "chronologie" | "liens" | "pistes" | "rapport" | "journal" | "acces";

/** Où en est l'affaire, de la preuve au rapport, et ce qui reste à faire. */
export function Synthese(props: {
  affaire: Affaire;
  analyses: Analyse[];
  suivie?: Activite["affaires"][number];
  aller: (onglet: Onglet, suite?: string) => void;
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

  const taches = tachesDeLAffaire({ affaire, analyses, suivie, liens, rapport });

  return (
    <>
      <Titre nom="Synthèse">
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
              {taches.map((t) => (
                <li key={t.titre} className={t.echec ? "incident" : undefined}>
                  <a href={`#${affaire.id}/${t.vers}`}>
                    <span>{t.titre}</span>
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
