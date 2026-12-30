import { Bug, Database, FileText, type LucideIcon, Mail, MemoryStick, Network, ScrollText } from "lucide-react";
import { useMemo } from "react";
import { Empreinte, Icone, rang } from "./composants";
import { dessiner } from "./empreinte";
import { formaterDate, formaterTaille } from "./format";
import type { Preuve } from "./service";

/** L'empreinte SHA-256 dessinée comme une empreinte digitale (voir empreinte.ts). Elle ne fait que montrer
 * les octets : c'est la valeur écrite, jamais le dessin, qui fait foi. */
export function Trace({ sha256, large }: { sha256: string; large?: boolean }) {
  const { fond, marques, minuties } = useMemo(() => dessiner(sha256, large ? 1 : 0), [sha256, large]);
  return (
    <svg className={large ? "dessin large" : "dessin"} viewBox="0 0 200 200" aria-hidden="true">
      <g className="pales">
        {fond.map((d, i) => <path key={i} d={d} style={rang(large ? i / 2 : i)} />)}
      </g>
      <g className="marques">
        {marques.map((d, i) => <path key={i} d={d} pathLength={1} style={rang(i)} />)}
      </g>
      {large && minuties.map((m) => <circle key={`${m.x} ${m.y}`} cx={m.x} cy={m.y} r={2.6} style={rang(m.rang)} />)}
    </svg>
  );
}

const genres: [RegExp, string, LucideIcon][] = [
  [/mémoire/i, "memoire", MemoryStick],
  [/disque/i, "disque", Database],
  [/réseau/i, "reseau", Network],
  [/journ/i, "journaux", ScrollText],
  [/courriel|messag|document|téléphone/i, "documents", Mail],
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
