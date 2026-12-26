import { type ReactNode, useCallback, useEffect, useRef, useState } from "react";
import { annoncer, type DemandeMotif, DialogueMotif, useFenetre } from "../composants";
import { appeler } from "../service";
import type { Compte, Suite } from "./types";

export const accorder = (n: number, un: string, plusieurs = `${un}s`) =>
  `${n.toLocaleString("fr")} ${n > 1 ? plusieurs : un}`;

/** Lit une adresse, puis la relit à intervalle régulier tant que la page est visible. */
export function useLecture<T>(chemin: string, intervalle?: number) {
  const [donnees, setDonnees] = useState<T>();
  const [erreur, setErreur] = useState<string>();
  const actuel = useRef(chemin);
  actuel.current = chemin;
  const charger = useCallback(async () => {
    try {
      const lues = await appeler<T>("GET", chemin);
      if (actuel.current !== chemin) return;
      setDonnees(lues);
      setErreur(undefined);
    } catch (e) {
      if (actuel.current === chemin) setErreur((e as Error).message);
    }
  }, [chemin]);
  useEffect(() => {
    void charger();
    if (!intervalle) return;
    const minuterie = setInterval(() => document.hidden || void charger(), intervalle);
    return () => clearInterval(minuterie);
  }, [charger, intervalle]);
  return { donnees, erreur, charger };
}

/** Montre une seule fois un mot de passe provisoire : il n'est gardé nulle part. */
export function MotDePasse(props: { identifiant: string; valeur: string; fermer: () => void }) {
  const { boite, onClose } = useFenetre(props.fermer);
  const [copie, setCopie] = useState(false);
  return (
    <dialog ref={boite} onClose={onClose} aria-labelledby="provisoire-titre">
      <h2 id="provisoire-titre">Mot de passe provisoire de {props.identifiant}</h2>
      <code className="provisoire">{props.valeur}</code>
      <p className="aide">
        Remettez-le en main propre ou par téléphone. Il ne sera plus affiché. À la première connexion,
        la personne choisit le sien et enregistre un code sur son téléphone.
      </p>
      <div className="boutons pied">
        <button
          onClick={async () => {
            await navigator.clipboard.writeText(props.valeur);
            setCopie(true);
          }}
        >
          {copie ? "Copié" : "Copier"}
        </button>
        <button className="discret" onClick={() => boite.current?.close()}>
          J'ai remis le mot de passe
        </button>
      </div>
    </dialog>
  );
}

type Cible = Pick<Compte, "sujet" | "identifiant">;
export type Action =
  | "desactivation"
  | "reactivation"
  | "reinitialisation"
  | "deverrouillage"
  | "fermeture-sessions"
  | "retrait-appareils";

const textes: Record<Action, (nom: string) => Omit<DemandeMotif, "suite"> & { fait: string }> = {
  desactivation: (nom) => ({
    question: `Désactiver le compte ${nom} ?`,
    consequence:
      "La personne est déconnectée et ne peut plus entrer. Son nom reste au journal et ses accès aux affaires sont gardés si le compte rouvre.",
    bouton: "Désactiver le compte",
    fait: `${nom} est désactivé.`,
  }),
  reactivation: (nom) => ({
    question: `Réactiver le compte ${nom} ?`,
    consequence: "La personne retrouve son mot de passe, ses rôles et ses accès aux affaires.",
    bouton: "Réactiver le compte",
    fait: `${nom} est réactivé.`,
  }),
  reinitialisation: (nom) => ({
    question: `Réinitialiser l'accès de ${nom} ?`,
    consequence:
      "Pour un mot de passe ou un téléphone perdu. La personne est déconnectée, reçoit un mot de passe provisoire et enregistre un nouveau code. Elle verra cette action à sa connexion.",
    bouton: "Réinitialiser l'accès",
    fait: `L'accès de ${nom} est réinitialisé.`,
  }),
  deverrouillage: (nom) => ({
    question: `Débloquer le compte ${nom} ?`,
    consequence: "Cinq erreurs de suite bloquent un compte quelques minutes. Il pourra réessayer aussitôt.",
    bouton: "Débloquer le compte",
    fait: `${nom} est débloqué.`,
  }),
  "fermeture-sessions": (nom) => ({
    question: `Fermer les sessions de ${nom} ?`,
    consequence: "La personne est déconnectée partout en cinq minutes au plus, et peut se reconnecter.",
    bouton: "Fermer les sessions",
    fait: `Les sessions de ${nom} sont fermées.`,
  }),
  "retrait-appareils": (nom) => ({
    question: `Retirer les appareils de confiance de ${nom} ?`,
    consequence:
      "Pour un ordinateur perdu ou prêté. La personne est déconnectée, et le code de son téléphone sera demandé partout à la prochaine connexion.",
    bouton: "Retirer les appareils",
    fait: `${nom} n'a plus d'appareil de confiance.`,
  }),
};

/** Pose la question, demande le motif, agit, puis relit l'écran. */
export function useActions(apres: () => Promise<unknown>): [ReactNode, (a: Action, c: Cible) => void] {
  const [demande, setDemande] = useState<{ action: Action; cible: Cible }>();
  const [provisoire, setProvisoire] = useState<{ identifiant: string; valeur: string }>();
  async function agir(action: Action, cible: Cible, motif: string) {
    try {
      const suite = await appeler<Suite>("POST", `/administration/comptes/${cible.sujet}/${action}`, { motif });
      if (suite.avertissement) annoncer("incident", suite.avertissement);
      annoncer("succes", textes[action](cible.identifiant).fait);
      if (suite.mot_de_passe) setProvisoire({ identifiant: cible.identifiant, valeur: suite.mot_de_passe });
    } catch (e) {
      annoncer("incident", (e as Error).message);
    }
    await apres();
  }
  return [
    <>
      {demande && (
        <DialogueMotif
          demande={{
            ...textes[demande.action](demande.cible.identifiant),
            suite: (motif) => void agir(demande.action, demande.cible, motif),
          }}
          fermer={() => setDemande(undefined)}
        />
      )}
      {provisoire && <MotDePasse {...provisoire} fermer={() => setProvisoire(undefined)} />}
    </>,
    (action, cible) => setDemande({ action, cible }),
  ];
}
