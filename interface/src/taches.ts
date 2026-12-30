import { CircleAlert, FileCheck, ListChecks, type LucideIcon, Mail, OctagonAlert, PenLine, ScrollText, Upload, Waypoints } from "lucide-react";
import { useEffect, useState } from "react";
import { dernieres, nommerOutil } from "./Analyses";
import { compterGraves } from "./composants";
import { type Activite, type Affaire, type Analyse, appeler, type Phrase, type RapportValide } from "./service";

export const compter = (n: number, un: string, plusieurs = `${un}s`) =>
  `${n.toLocaleString("fr")} ${n > 1 ? plusieurs : un}`;

export interface Tache {
  titre: string;
  pourquoi: string;
  bouton: string;
  /** L'écran où agir, après l'adresse de l'affaire. */
  vers: string;
  icone: LucideIcon;
  echec?: boolean;
}

/** Ce qui reste à faire dans une affaire, dans l'ordre où le faire. La première est la prochaine action. */
export function tachesDeLAffaire(vue: {
  affaire: Affaire;
  analyses: Analyse[];
  suivie?: Activite["affaires"][number];
  liens?: { confirmes: number; attente: number };
  rapport?: { phrases: Phrase[]; valides: RapportValide[] };
}): Tache[] {
  const { affaire, analyses, liens, rapport } = vue;
  if (affaire.statut !== "ouverte") return [];
  if (affaire.preuves.length === 0)
    return [
      {
        titre: "Déposer une première preuve", pourquoi: "Tout part d'elle : l'original est scellé, puis on travaille sur une copie.",
        bouton: "Aller aux preuves", vers: "preuves", icone: Upload,
      },
    ];
  const taches: Tache[] = [];
  const nomDe = (id: string) => affaire.preuves.find((p) => p.id === id)?.nom ?? "une preuve";
  const analysees = new Set(analyses.filter((a) => a.etat !== "annulee").map((a) => a.preuve_id));
  const vierges = affaire.preuves.filter((p) => !analysees.has(p.id));
  const [vierge] = vierges;
  if (vierge)
    taches.push({
      titre: `Analyser ${vierges.length > 1 ? compter(vierges.length, "preuve") : vierge.nom}`,
      pourquoi: vierges.length > 1 ? `À commencer par ${vierge.nom}.` : "Cette preuve n'a encore aucune analyse.",
      bouton: "Préparer l'analyse", vers: `preuves/${vierge.id}`, icone: ListChecks,
    });

  // Des journaux sortis d'un disque, dont aucune preuve tirée de lui n'a encore lu le contenu.
  const lus = (disque: string, outils: string[]) => {
    const tirees = new Set(affaire.preuves.filter((p) => p.origine_id === disque).map((p) => p.id));
    return analyses.some((a) => tirees.has(a.preuve_id) && outils.includes(a.outil) && a.etat !== "annulee");
  };
  for (const a of dernieres(analyses).filter((x) => x.outil === "sleuthkit")) {
    const { journal_windows = 0, journal_web = 0, document_extrait = 0 } = a.constats ?? {};
    if (document_extrait && !lus(a.preuve_id, ["documents"]))
      taches.push({
        titre: `Lire ${compter(document_extrait, "courriel, document ou trace", "courriels, documents et traces")} de ${nomDe(a.preuve_id)}`,
        pourquoi: "Ils ont été sortis de l'image du disque, fichiers effacés compris.",
        bouton: "Voir les fichiers", vers: `disque/${a.id}`, icone: Mail,
      });
    for (const [nombre, sorte, outils] of [
      [journal_windows, "Windows", ["hayabusa", "plaso"]],
      [journal_web, "web", ["web"]],
    ] as const)
      if (nombre && !lus(a.preuve_id, [...outils]))
        taches.push({
          titre: `Analyser ${compter(nombre, `journal ${sorte} sorti`, `journaux ${sorte} sortis`)} de ${nomDe(a.preuve_id)}`,
          pourquoi: "Ils étaient dans l'image du disque.",
          bouton: "Voir les journaux", vers: `disque/${a.id}`, icone: ScrollText,
        });
  }

  const phrases = rapport?.phrases.length ?? 0;
  const graves = compterGraves(vue.suivie?.alertes);
  if (graves && rapport && !phrases)
    taches.push({
      titre: `Examiner ${compter(graves, "alerte grave", "alertes graves")}`,
      pourquoi: "Commencez par les critiques, et citez ce qui compte dans le rapport.",
      bouton: "Examiner les alertes", vers: "comprendre", icone: OctagonAlert,
    });
  if (liens?.attente)
    taches.push({
      titre: `Examiner ${compter(liens.attente, "lien proposé", "liens proposés")}`,
      pourquoi: "Le même élément est dans plusieurs preuves.",
      bouton: "Examiner les liens", vers: "comprendre/liens", icone: Waypoints,
    });
  const [ratee, ...autres] = dernieres(analyses).filter((a) => a.etat === "echouee");
  if (ratee)
    taches.push({
      titre: autres.length
        ? `Reprendre ${compter(autres.length + 1, "analyse en échec", "analyses en échec")}`
        : `Reprendre ${nommerOutil(ratee.outil)} sur ${nomDe(ratee.preuve_id)}`,
      pourquoi: ratee.message, bouton: "Voir l'échec", vers: "analyses", icone: CircleAlert, echec: true,
    });
  if (rapport && !phrases && analyses.some((a) => a.constats))
    taches.push({
      titre: "Écrire la première phrase du rapport",
      pourquoi: "Choisissez un constat, puis « Citer dans le rapport ».",
      bouton: "Choisir un constat", vers: "comprendre", icone: PenLine,
    });
  if (phrases && !rapport?.valides.length)
    taches.push({
      titre: "Faire valider le rapport par un responsable",
      pourquoi: `Il contient ${compter(phrases, "phrase")}.`,
      bouton: "Relire le rapport", vers: "rapport", icone: FileCheck,
    });
  return taches;
}

/** Les avis et les phrases d'une affaire : ce que ses analyses ne disent pas. */
export function useAvancement(a: Affaire, analyses: Analyse[]) {
  const [liens, setLiens] = useState<{ confirmes: number; attente: number }>();
  const [rapport, setRapport] = useState<{ phrases: Phrase[]; valides: RapportValide[] }>();
  const [lu, setLu] = useState(false);
  const finies = analyses.filter((x) => x.finie_le).length;
  useEffect(() => {
    let actuel = true;
    // Un service arrêté retire une ligne de conseil ; l'écran affiché dit l'erreur.
    void Promise.allSettled([
      appeler<{ total: number; confirmes: number }>("GET", `/liens?affaire=${a.id}&avis=aucun`).then(
        (r) => actuel && setLiens({ confirmes: r.confirmes, attente: r.total }),
      ),
      appeler<{ phrases: Phrase[]; valides: RapportValide[] }>("GET", `/rapport?affaire=${a.id}`).then(
        (r) => actuel && setRapport(r),
      ),
    ]).then(() => actuel && setLu(true));
    return () => {
      actuel = false;
    };
  }, [a, finies]);
  return { liens, rapport, lu };
}
