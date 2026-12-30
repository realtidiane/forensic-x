import { useState } from "react";
import type { GenreLien, Lien } from "./service";

const HAUTEUR = 66;
const LARGEUR = 640;
const BOITE = 222;
/** Au-delà, les traits se confondent : la liste prend le relais. */
const MAXIMUM = 14;
const couper = (t: string, n = 23) => (t.length > n ? `${t.slice(0, n - 13)}…${t.slice(-12)}` : t);

/** Les preuves à gauche, ce qu'elles ont en commun à droite. Survoler isole un lien ou une preuve. */
export function CarteDesLiens(props: {
  liens: Lien[];
  noms: Map<string, string>;
  genre: (genre: GenreLien) => string;
  ouvrir: (lien: Lien) => void;
  choisi?: string;
}) {
  const [vise, setVise] = useState<string>();
  const liens = props.liens.slice(0, MAXIMUM);
  const preuves = [...new Set(liens.flatMap((l) => l.sources.map((s) => s.preuve_id)))];
  const rangs = Math.max(liens.length, preuves.length);
  const place = (rang: number, sur: number) => ((rang + 0.5) * rangs * HAUTEUR) / sur;
  const cle = (l: Lien) => `${l.genre} ${l.valeur}`;
  const touche = (l: Lien, preuve?: string) =>
    !vise || vise === cle(l) || (preuve ? vise === preuve : l.sources.some((s) => s.preuve_id === vise));
  const viser = (c?: string) => () => setVise(c);
  return (
    <figure className="carte-liens">
      <div className="toile">
        <svg
          viewBox={`0 0 ${LARGEUR} ${rangs * HAUTEUR}`}
          role="group"
          aria-label={`Carte de ${liens.length} liens entre ${preuves.length} preuves`}
        >
          {liens.map((l, i) =>
            [...new Set(l.sources.map((s) => s.preuve_id))].map((p) => {
              const y1 = place(preuves.indexOf(p), preuves.length);
              const y2 = place(i, liens.length);
              const milieu = LARGEUR / 2;
              return (
                <path
                  key={`${cle(l)} ${p}`}
                  className={`${l.avis?.decision ?? ""} ${props.choisi === l.valeur ? "choisi" : ""} ${touche(l, p) ? "" : "estompe"}`}
                  d={`M${BOITE} ${y1}C${milieu} ${y1} ${milieu} ${y2} ${LARGEUR - BOITE} ${y2}`}
                />
              );
            }),
          )}
          {preuves.map((p, i) => (
            <g
              key={p}
              className={`noeud preuve ${!vise || vise === p || liens.some((l) => cle(l) === vise && l.sources.some((s) => s.preuve_id === p)) ? "" : "estompe"}`}
              transform={`translate(0 ${place(i, preuves.length) - 20})`}
              onPointerEnter={viser(p)}
              onPointerLeave={viser()}
            >
              <title>{props.noms.get(p)}</title>
              <rect width={BOITE} height={40} rx={5} />
              <rect className="talon" width={8} height={40} rx={3} />
              <text x={20} y={25}>
                {couper(props.noms.get(p) ?? "")}
              </text>
            </g>
          ))}
          {liens.map((l, i) => (
            <g
              key={cle(l)}
              className={`noeud ${touche(l) ? "" : "estompe"} ${props.choisi === l.valeur ? "choisi" : ""} ${l.avis?.decision ?? "ouvert"}`}
              transform={`translate(${LARGEUR - BOITE} ${place(i, liens.length) - 23})`}
              role="button"
              tabIndex={0}
              aria-label={`${l.noms[0] ?? l.valeur} ${props.genre(l.genre)}${l.avis ? (l.avis.decision === "confirme" ? ", confirmé" : ", rejeté") : ""}`}
              onPointerEnter={viser(cle(l))}
              onPointerLeave={viser()}
              onFocus={viser(cle(l))}
              onBlur={viser()}
              onClick={() => props.ouvrir(l)}
              onKeyDown={(e) => {
                if (e.key !== "Enter" && e.key !== " ") return;
                e.preventDefault();
                props.ouvrir(l);
              }}
            >
              <title>{[...l.noms, l.valeur].join(", ")}</title>
              <rect width={BOITE} height={46} rx={5} />
              <text x={12} y={19}>
                {couper(l.noms[0] ?? l.valeur)}
              </text>
              {" "}
              <text className="genre" x={12} y={36}>
                {props.genre(l.genre)}
                {l.avis && (l.avis.decision === "confirme" ? ", confirmé" : ", rejeté")}
              </text>
            </g>
          ))}
        </svg>
      </div>
      <figcaption>
        <small>
          {props.liens.length > MAXIMUM && `Les ${MAXIMUM} liens les plus appuyés. `}
          Trait épais : lien confirmé. Pointillé : lien rejeté. Choisissez un élément pour lire sa fiche.
        </small>
      </figcaption>
    </figure>
  );
}
