import { Bug, Database, FileText, type LucideIcon, MemoryStick, Network, ScrollText } from "lucide-react";
import { Empreinte, Icone, rang } from "./composants";
import { formaterDate, formaterTaille } from "./format";
import type { Preuve } from "./service";

/** L'empreinte SHA-256 dessinée : un octet, un trait. Deux fichiers différents ne se ressemblent pas. */
export function Trace({ sha256, large }: { sha256: string; large?: boolean }) {
  const octets = sha256.match(/../g)?.map((o) => parseInt(o, 16)) ?? [];
  return (
    <svg className={large ? "dessin large" : "dessin"} viewBox="0 0 128 32" preserveAspectRatio="none" aria-hidden="true">
      {octets.map((o, i) => {
        const h = 3 + (o / 255) * 27;
        return <rect key={i} style={rang(i)} x={i * 4 + 0.6} width={2.4} y={16 - h / 2} height={h} rx={1.2} />;
      })}
    </svg>
  );
}

const genres: [RegExp, string, LucideIcon][] = [
  [/mémoire/i, "memoire", MemoryStick],
  [/disque/i, "disque", Database],
  [/réseau/i, "reseau", Network],
  [/journ/i, "journaux", ScrollText],
  [/programme/i, "programme", Bug],
];
export const genreDe = (nature: string) => genres.find(([r]) => r.test(nature)) ?? ([/./, "autre", FileText] as const);

/** La nature d'une preuve, reconnaissable d'un coup d'œil : une forme, jamais une couleur seule. */
export function Vignette({ nature, grande }: { nature: string; grande?: boolean }) {
  return (
    <span className={grande ? "vignette grande" : "vignette"} aria-hidden="true">
      <Icone de={genreDe(nature)[2]} />
    </span>
  );
}

/** L'étiquette de scellé d'une preuve, comme celle qu'on attache à un sac. */
export function Etiquette({ preuve: p, reference }: { preuve: Preuve; reference: string }) {
  return (
    <aside className="etiquette" aria-label={`Scellé de ${p.nom}`}>
      <header>
        <span className="oeillet" aria-hidden="true" />
        <div>
          <strong>Scellé</strong>
          <span className="mono">{reference}</span>
        </div>
      </header>
      <Trace key={p.sha256} sha256={p.sha256} large />
      <Empreinte sha256={p.sha256} />
      <dl>
        <dt>Déposée le</dt>
        <dd>{formaterDate(p.deposee_le)}</dd>
        <dt>Remise par</dt>
        <dd>
          {p.remettant}, {p.lieu}
        </dd>
        <dt>Taille</dt>
        <dd>{formaterTaille(p.taille)}</dd>
        <dt>Autorisation</dt>
        <dd>{p.autorisation}</dd>
      </dl>
      <p>Cette empreinte est calculée à partir du fichier. Un seul octet changé, et elle ne serait plus la même.</p>
    </aside>
  );
}
