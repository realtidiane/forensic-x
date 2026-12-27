import { X } from "lucide-react";
import { type CSSProperties, type FormEvent, type PointerEvent, useEffect, useId, useMemo, useRef, useState } from "react";
import { nommerOutil } from "./Analyses";
import { graduations } from "./Bande";
import { Icone, rang as paraitre, valeurs } from "./composants";
import { ecrireInstant, lireInstant } from "./format";
import { appeler, type Densite } from "./service";

const N = 160;
/** Sous la courbe, ses échos : ils la remplissent sans ajouter de donnée. */
const ECHOS = [0.84, 0.68, 0.53, 0.39, 0.26, 0.14];
/** Au-delà, les noms se recouvrent : la liste sous la frise les donne tous. */
const REPERES_MAX = 6;
const RANGS_MAX = 3;
const nombre = (n: number) => n.toLocaleString("fr");
export type Periode = readonly [number, number];
export interface Moment {
  cle: string;
  date: string;
  nom: string;
  gravite: string;
}

/** Une date écrite aussi court que l'étendue montrée le permet. Toujours en UTC. */
export function dater(t: number | string, etendue: number): string {
  const [jour = "", heure = ""] = ecrireInstant(new Date(t)).split(" ");
  if (etendue < 600_000) return heure;
  if (etendue < 129_600_000) return heure.slice(0, 5);
  return etendue < 5_184_000_000 ? `${jour.slice(0, 5)} ${heure.slice(0, 5)}` : jour;
}

/** Toute l'affaire sur un seul axe : la masse des constats, les alertes graves dessous, et les moments à lire. */
export function Frise(props: {
  affaire: string;
  moments: Moment[];
  choisi?: string;
  choisir?: (cle: string) => void;
  periode?: Periode;
  borner?: (p?: Periode) => void;
  /** Sur la console : plus haute, avec moins de repères écrits. */
  ample?: boolean;
  /** Change quand une analyse finit : la frise est relue. */
  version?: unknown;
}) {
  const { affaire, ample, borner, periode, version } = props;
  const aire = useId();
  /** `avant` : l'étendue montrée juste avant, d'où la nouvelle s'ouvre. */
  const [{ vue, avant }, setLue] = useState<{ vue?: Densite; avant?: Periode }>({});
  const [large, setLarge] = useState(0);
  const [vise, setVise] = useState<number>();
  const [depart, setDepart] = useState<number>();
  const toile = useRef<HTMLDivElement>(null);
  const [debutVoulu, finVoulue] = periode ?? [];
  useEffect(() => {
    let actuel = true;
    const demande = new URLSearchParams({ affaire, tranches: String(N) });
    if (debutVoulu !== undefined && finVoulue !== undefined) {
      demande.set("debut", new Date(debutVoulu).toISOString());
      demande.set("fin", new Date(finVoulue).toISOString());
    }
    // Secondaire : sans la frise, tout se lit encore dans la liste.
    appeler<Densite>("GET", `/chronologie/densite?${demande}`).then(
      (r) =>
        actuel &&
        setLue(({ vue: v, avant }) => ({
          vue: r,
          // Une simple relecture garde la même étendue : elle ne rejoue rien.
          avant: !v?.debut || !v.fin || (v.debut === r.debut && v.fin === r.fin) ? avant : [Date.parse(v.debut), Date.parse(v.fin)],
        })),
      () => actuel && setLue((l) => (l.vue ? l : { vue: { total: 0, hors: 0, debut: null, fin: null, sources: [] } })),
    );
    return () => {
      actuel = false;
    };
  }, [affaire, debutVoulu, finVoulue, version]);
  const lue = !!vue?.debut;
  useEffect(() => {
    if (!toile.current) return;
    const o = new ResizeObserver(([e]) => e && setLarge(e.contentRect.width));
    o.observe(toile.current);
    return () => o.disconnect();
  }, [lue]);
  const { tous, graves } = useMemo(() => {
    const somme = (lire: (s: Densite["sources"][number]) => number[]) =>
      Array.from({ length: N }, (_, i) => (vue?.sources ?? []).reduce((n, s) => n + (lire(s)[i] ?? 0), 0));
    return { tous: somme((s) => s.nombres), graves: somme((s) => s.graves) };
  }, [vue]);
  const jeton = periode && (
    <button className="jeton" onClick={() => borner?.()}>
      {ecrireInstant(new Date(periode[0]))} au {ecrireInstant(new Date(periode[1]))}
      <Icone de={X} />
      <span className="cache">Montrer toute la période</span>
    </button>
  );
  if (vue && !vue.debut)
    return periode ? (
      <section className="frise" aria-label="Frise de l'affaire">
        <header>
          <h2>Aucun constat daté dans cette période</h2>
          {jeton}
        </header>
      </section>
    ) : null;
  if (!vue?.debut || !vue.fin) return <div className="frise vide-frise" />;
  const debut = Date.parse(vue.debut);
  const fin = Date.parse(vue.fin);
  const x = (t: number) => ((t - debut) / Math.max(1, fin - debut)) * large;
  const etendue = fin - debut;
  const pas = large / N;
  const instant = (i: number) => debut + ((fin - debut) * i) / N;

  // Les moments tiennent sur une ligne si elle suffit, sinon sur autant de rangs qu'il en faut.
  const visibles = props.moments.filter((m) => Date.parse(m.date) >= debut && Date.parse(m.date) <= fin);
  const tries = visibles.slice(0, REPERES_MAX).sort((a, b) => Date.parse(a.date) - Date.parse(b.date));
  const largeur = (m: Moment) => Math.min(290, m.nom.length * 6.6 + (etendue < 129_600_000 ? 72 : 118));
  const somme = tries.reduce((t, m) => t + largeur(m) + 8, -8);
  const alignes = somme <= large;
  const milieu = tries.reduce((t, m) => t + x(Date.parse(m.date)), 0) / Math.max(1, tries.length);
  let suivant = Math.max(0, Math.min(large - somme, milieu - somme / 2));
  const libres: number[] = alignes && tries.length ? [0] : [];
  const places = tries.map((m) => {
    const ici = x(Date.parse(m.date));
    const l = largeur(m);
    if (alignes) {
      const gauche = suivant;
      suivant += l + 8;
      return { m, ici, gauche, rang: 0, l };
    }
    const gauche = Math.min(Math.max(0, ici - 1), Math.max(0, large - l));
    let rang = libres.findIndex((r) => r + 8 <= gauche);
    if (rang < 0) rang = libres.length;
    // Sans place, seul le point reste sur la frise.
    if (rang >= (ample ? 2 : RANGS_MAX)) return { m, ici, gauche, rang: -1, l };
    libres[rang] = gauche + l;
    return { m, ici, gauche, rang, l };
  });
  const haut = libres.length * 30 + (alignes ? 26 : 12);
  const H1 = ample ? 118 : 104;
  const H2 = 34;
  const sol = haut + H1;
  const max1 = Math.sqrt(Math.max(1, ...tous));
  const max2 = Math.sqrt(Math.max(1, ...graves));
  const tracer = (part: number) =>
    tous.map((n, i) => `${i ? "L" : "M"}${((i + 0.5) * pas).toFixed(1)} ${(sol - (Math.sqrt(n) / max1) * H1 * part).toFixed(1)}`).join("");
  const trait = tracer(1);
  // Changer de période ouvre la nouvelle depuis sa place dans l'ancienne : on voit où l'on entre.
  const ouverture = avant && (avant[0] !== debut || avant[1] !== fin)
    ? ({
        "--k": Math.min(40, etendue / Math.max(1, avant[1] - avant[0])),
        "--dx": `${((debut - avant[0]) / Math.max(1, avant[1] - avant[0])) * large}px`,
      } as CSSProperties)
    : undefined;
  const placer = (e: PointerEvent<HTMLDivElement>) =>
    Math.max(0, Math.min(N - 1, Math.floor((e.clientX - e.currentTarget.getBoundingClientRect().left) / pas)));
  const cadre: Periode | undefined =
    depart !== undefined && vise !== undefined ? [instant(Math.min(depart, vise)), instant(Math.max(depart, vise) + 1)] : undefined;
  /** Les constats de la tranche visée, ou du cadre qu'on trace. */
  const compter = (nombres: number[]) =>
    nombres
      .slice(Math.min(depart ?? vise ?? 0, vise ?? 0), Math.max(depart ?? vise ?? 0, vise ?? 0) + 1)
      .reduce((a, b) => a + b, 0);
  const pic = tous.indexOf(Math.max(...tous));
  const duMoment = vise === undefined || depart !== undefined ? [] : visibles.filter((m) => {
    const t = Date.parse(m.date);
    return t >= instant(vise) && t < instant(vise + 1);
  });
  const totalGraves = graves.reduce((a, b) => a + b, 0);
  return (
    <section className={ample ? "frise ample" : "frise"} aria-label="Frise de l'affaire">
      <header>
        <h2>Chronologie des constats</h2>
        <ul className="reperes">
          <li>
            <i className="tous" />
            Constats datés <strong>{nombre(vue.total)}</strong>
          </li>
          <li>
            <i className="graves" />
            Alertes graves <strong>{nombre(totalGraves)}</strong>
          </li>
          <li>
            {borner && !periode ? (
              <button
                className="nu pic"
                title="Agrandir autour du pic"
                onClick={() => borner([instant(Math.max(0, pic - 4)), instant(Math.min(N, pic + 5))])}
              >
                Pic le <strong>{ecrireInstant(new Date(instant(pic))).slice(0, 16)}</strong>
              </button>
            ) : (
              <>Pic le <strong>{ecrireInstant(new Date(instant(pic))).slice(0, 16)}</strong></>
            )}
          </li>
        </ul>
        {jeton ?? <small>{borner && "Glissez sur la frise pour choisir une période"}</small>}
      </header>
      <div
        className="toile-frise"
        ref={toile}
        onPointerMove={(e) => setVise(placer(e))}
        onPointerLeave={() => depart === undefined && setVise(undefined)}
        onPointerDown={(e) => {
          if (!borner || e.button !== 0 || (e.target as Element).closest("button")) return;
          e.currentTarget.setPointerCapture(e.pointerId);
          setDepart(placer(e));
        }}
        onPointerUp={() => {
          if (depart !== undefined && vise !== undefined && Math.abs(vise - depart) > 1 && cadre) borner?.(cadre);
          setDepart(undefined);
        }}
        onPointerCancel={() => setDepart(undefined)}
      >
        <svg height={sol + H2 + 32} role="img" aria-label={`${nombre(vue.total)} constats, dont ${nombre(totalGraves)} alertes graves, du ${ecrireInstant(new Date(debut))} au ${ecrireInstant(new Date(fin))} UTC.`}>
          <defs>
            <linearGradient id={aire} x1="0" x2="0" y1="0" y2="1">
              <stop offset="0" stopColor="var(--serie)" stopOpacity="0.42" />
              <stop offset="1" stopColor="var(--serie)" stopOpacity="0.04" />
            </linearGradient>
          </defs>
          {(large ? graduations(debut, fin, large) : []).map(([t, nom]) => (
            <g key={t}>
              <line className="grille-v" x1={x(t)} x2={x(t)} y1={haut} y2={sol + H2 + 8} />
              <text x={x(t)} y={sol + H2 + 24} textAnchor={x(t) < 20 ? "start" : x(t) > large - 20 ? "end" : "middle"}>
                {nom}
              </text>
            </g>
          ))}
          <clipPath id={`${aire}c`}>
            <rect x={-1} y={0} width={large + 2} height={sol + H2 + 6} />
          </clipPath>
          <g clipPath={`url(#${aire}c)`}>
            <g key={`${vue.debut} ${vue.fin}`} className={ouverture ? "ouverte" : "deroulee"} style={ouverture}>
              <path fill={`url(#${aire})`} d={`${trait}L${large} ${sol}L0 ${sol}Z`} />
              {ECHOS.map((part) => <path key={part} className="echo" d={tracer(part)} />)}
              <path className="contour" d={trait} />
              {graves.map((n, i) => {
                const h = n ? Math.max(3, (Math.sqrt(n) / max2) * H2) : 0;
                return n > 0 && <rect key={i} className="graves" style={paraitre(i)} x={i * pas + 0.75} width={Math.max(2, pas - 1.5)} y={sol + 3} height={h} />;
              })}
            </g>
          </g>
          <line className="sol" x1={0} x2={large} y1={sol + 1} y2={sol + 1} />
          {places.map(({ m, ici, rang, gauche, l }) => (
            <g key={m.cle} className={`moment ${m.gravite} ${m.cle === props.choisi ? "choisi" : ""}`} style={paraitre(Math.round(ici / pas))}>
              {rang >= 0 && <path d={alignes ? `M${gauche + l / 2} 26V36L${ici} ${haut - 6}V${sol}` : `M${ici} ${rang * 30 + 26}V${sol}`} />}
              <circle cx={ici} cy={sol + 1} r={m.cle === props.choisi ? 5.5 : 4} />
            </g>
          ))}
          {cadre && (
            <>
              <rect className="voile" x={0} width={Math.max(0, x(cadre[0]))} y={haut - 6} height={sol + H2 + 10 - haut} />
              <rect className="voile" x={x(cadre[1])} width={Math.max(0, large - x(cadre[1]))} y={haut - 6} height={sol + H2 + 10 - haut} />
              <rect className="cadre-frise" x={x(cadre[0])} width={x(cadre[1]) - x(cadre[0])} y={haut - 6} height={sol + H2 + 10 - haut} rx={3} />
            </>
          )}
          {vise !== undefined && depart === undefined && <line className="viseur" x1={(vise + 0.5) * pas} x2={(vise + 0.5) * pas} y1={haut} y2={sol + H2 + 4} />}
        </svg>
        {places.map(({ m, ici, gauche, rang, l }) => rang >= 0 && (
            <button key={m.cle} className={`drapeau ${m.gravite}`} style={{ left: gauche, top: rang * 30, width: l, ...paraitre(Math.round(ici / pas)) }} aria-pressed={m.cle === props.choisi} onClick={() => props.choisir?.(m.cle)}>
              <time>{dater(m.date, etendue)}</time>
              <span>{m.nom}</span>
            </button>
          ))}
        {vise !== undefined && (
          <div className="bulle" style={{ top: haut, ...(vise < N / 2 ? { left: (vise + 1) * pas + 10 } : { right: large - vise * pas + 10 }) }}>
            <strong className="mono">
              {ecrireInstant(new Date(cadre ? cadre[0] : instant(vise)))}
              <br />
              au {ecrireInstant(new Date(cadre ? cadre[1] : instant(vise + 1)))}
            </strong>
            <dl>
              {vue.sources.map((s) => compter(s.nombres) > 0 && (
                <div key={s.outil}>
                  <dt>{nommerOutil(s.outil)}</dt>
                  <dd>{nombre(compter(s.nombres))}</dd>
                </div>
              ))}
              {compter(graves) > 0 && (
                <div className="incident">
                  <dt>Alertes graves</dt>
                  <dd>{nombre(compter(graves))}</dd>
                </div>
              )}
            </dl>
            {duMoment.length > 0 && (
              <ul>
                {duMoment.slice(0, 3).map((m) => <li key={m.cle} className={m.gravite}>{m.nom}</li>)}
                {duMoment.length > 3 && <li>et {duMoment.length - 3} de plus</li>}
              </ul>
            )}
          </div>
        )}
      </div>
      <footer>
        <small>
          Heures en UTC. Hauteurs resserrées, pour que les faits rares se voient.
          {vue.hors > 0 &&
            ` ${nombre(vue.hors)} ${vue.hors > 1 ? "constats sont datés" : "constat est daté"} loin de cette période : la vue « Par date » les montre.`}
        </small>
        {borner && <DatesExactes periode={periode ?? [debut, fin]} borner={borner} />}
      </footer>
    </section>
  );
}

/** La même chose que le cadre tracé à la souris, au clavier. */
function DatesExactes({ periode, borner }: { periode: Periode; borner: (p: Periode) => void }) {
  const [erreur, setErreur] = useState<string>();
  const id = useId();
  const choisir = (e: FormEvent<HTMLFormElement>) => {
    e.preventDefault();
    const saisie = valeurs(e.currentTarget);
    const debut = lireInstant(saisie.debut ?? "");
    const fin = lireInstant(saisie.fin ?? "", true);
    if (!debut || !fin) return setErreur("Écrivez chaque date comme 11/09/2020 12:10.");
    if (debut >= fin) return setErreur("La date de fin précède la date de début.");
    setErreur(undefined);
    borner([Date.parse(debut), Date.parse(fin)]);
  };
  return (
    <details className="dates-exactes">
      <summary>Choisir des dates</summary>
      <form key={periode.join()} onSubmit={choisir} aria-describedby={id}>
        <label>
          Du <input name="debut" className="date" defaultValue={ecrireInstant(new Date(periode[0]))} />
        </label>
        <label>
          au <input name="fin" className="date" defaultValue={ecrireInstant(new Date(periode[1]))} />
        </label>
        <button className="discret">Appliquer la période</button>
        <span id={id} className={erreur ? "erreur" : "cache"} role={erreur && "alert"}>
          {erreur ?? "Dates en UTC : jj/mm/aaaa, puis l'heure si besoin."}
        </span>
      </form>
    </details>
  );
}
