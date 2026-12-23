import type { LucideIcon } from "lucide-react";
import { useEffect, useId, useRef, useState } from "react";
import { Icone } from "./composants";
import { simplifier } from "./format";

export interface Destination {
  nom: string;
  detail?: string;
  vers: string;
  icone: LucideIcon;
  /** Se cherche aussi, sans s'afficher : l'empreinte d'une preuve. */
  indice?: string;
}

/** Aller n'importe où au clavier : Ctrl+K, quelques lettres, Entrée. */
export function Palette(props: { pages: Destination[]; fermer: () => void }) {
  const boite = useRef<HTMLDialogElement>(null);
  const [saisie, setSaisie] = useState("");
  const [rang, setRang] = useState(0);
  const id = useId();
  useEffect(() => boite.current?.showModal(), []);
  const mots = simplifier(saisie).split(/\s+/);
  const vues = props.pages
    .filter((d) => mots.every((m) => simplifier(`${d.nom} ${d.detail ?? ""} ${d.indice ?? ""}`).includes(m)))
    .slice(0, 30);
  const partir = (d?: Destination) => {
    if (!d) return;
    window.location.hash = d.vers;
    boite.current?.close();
  };
  return (
    <dialog ref={boite} className="palette" aria-label="Aller à une affaire, une preuve ou une page" onClose={props.fermer}>
      <input
        role="combobox"
        aria-expanded="true"
        aria-controls={id}
        aria-activedescendant={vues[rang] && `${id}-${rang}`}
        aria-label="Affaire, preuve, empreinte ou page"
        placeholder="Affaire, preuve, empreinte ou page"
        autoFocus
        value={saisie}
        onChange={(e) => {
          setSaisie(e.target.value);
          setRang(0);
        }}
        onKeyDown={(e) => {
          const pas = { ArrowDown: 1, ArrowUp: -1 }[e.key];
          if (pas && vues.length) {
            e.preventDefault();
            const suite = (rang + pas + vues.length) % vues.length;
            setRang(suite);
            document.getElementById(`${id}-${suite}`)?.scrollIntoView({ block: "nearest" });
          } else if (e.key === "Enter") {
            e.preventDefault();
            partir(vues[rang]);
          }
        }}
      />
      {vues.length === 0 && <p className="aide">Rien ne porte ce nom.</p>}
      <ul id={id} role="listbox" aria-label="Destinations">
        {vues.map((d, i) => (
          <li
            key={d.vers}
            id={`${id}-${i}`}
            role="option"
            aria-selected={i === rang}
            onPointerMove={() => setRang(i)}
            onClick={() => partir(d)}
          >
            <Icone de={d.icone} />
            {d.nom}
            {d.detail && <small>{d.detail}</small>}
          </li>
        ))}
      </ul>
    </dialog>
  );
}
