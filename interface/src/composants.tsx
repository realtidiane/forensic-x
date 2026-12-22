import { type InputHTMLAttributes, type ReactNode, useEffect, useId, useRef, useState } from "react";

export function valeurs(formulaire: HTMLFormElement): Record<string, string> {
  return Object.fromEntries(
    [...new FormData(formulaire)].filter((c): c is [string, string] => typeof c[1] === "string"),
  );
}

interface ProprietesChamp extends InputHTMLAttributes<HTMLInputElement> {
  nom: string;
  libelle: string;
  aide?: string;
}

export function Champ({ nom, libelle, aide, required = true, ...reste }: ProprietesChamp) {
  const id = useId();
  return (
    <div className="champ">
      <label htmlFor={id}>
        {libelle}
        {!required && <small> (facultatif)</small>}
      </label>
      <input
        id={id}
        name={nom}
        required={required}
        aria-describedby={aide && `${id}-aide`}
        {...reste}
      />
      {aide && <small id={`${id}-aide`}>{aide}</small>}
    </div>
  );
}

export function Erreur({ message }: { message?: string }) {
  return message ? (
    <p className="erreur" role="alert">
      {message}
    </p>
  ) : null;
}

/** Découpe l'empreinte en groupes de 8, pour la comparer à l'œil avec celle d'un procès-verbal. */
export function Empreinte({ sha256 }: { sha256: string }) {
  return (
    <code className="empreinte" aria-label={`SHA-256 ${sha256}`}>
      {sha256.match(/.{8}/g)?.map((groupe, i) => (
        <span key={i}>{groupe}</span>
      ))}
    </code>
  );
}

export interface DemandeMotif {
  question: string;
  consequence: string;
  bouton: string;
  /** « Annuler » par défaut, à remplacer quand l'action est elle-même une annulation. */
  refus?: string;
  /** Champs propres à cette action, placés avant le motif. */
  champs?: ReactNode;
  /** Dit pourquoi la saisie ne convient pas, ou rien si elle convient. */
  verifier?: (saisie: Record<string, string>) => string | undefined;
  suite: (motif: string, saisie: Record<string, string>) => void;
}

/** Le motif est inscrit au journal : aucune de ces actions ne part sans lui. */
export function DialogueMotif({ demande, fermer }: { demande: DemandeMotif; fermer: () => void }) {
  const boite = useRef<HTMLDialogElement>(null);
  const [erreur, setErreur] = useState<string>();
  useEffect(() => boite.current?.showModal(), []);
  return (
    <dialog ref={boite} onClose={fermer} aria-labelledby="motif-question">
      <form
        onSubmit={(e) => {
          e.preventDefault();
          const saisie = valeurs(e.currentTarget);
          const motif = saisie.motif?.trim();
          if (!motif) return;
          const refus = demande.verifier?.(saisie);
          setErreur(refus);
          if (refus) return;
          boite.current?.close();
          demande.suite(motif, saisie);
        }}
      >
        <h2 id="motif-question">{demande.question}</h2>
        <p className="aide">{demande.consequence}</p>
        {demande.champs}
        <Champ
          nom="motif"
          libelle="Motif"
          pattern=".*\S.*"
          maxLength={2000}
          autoFocus={!demande.champs}
        />
        <Erreur message={erreur} />
        <div className="boutons">
          <button>{demande.bouton}</button>
          <button type="button" className="discret" onClick={() => boite.current?.close()}>
            {demande.refus ?? "Annuler"}
          </button>
        </div>
      </form>
    </dialog>
  );
}
