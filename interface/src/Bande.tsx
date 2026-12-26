import { type PointerEvent, useEffect, useRef, useState } from "react";
import { nommerOutil } from "./Analyses";
import { Erreur } from "./composants";
import { ecrireInstant } from "./format";
import { appeler, type Densite } from "./service";

const LIGNE = 30;
const AXE = 24;
const TRANCHES = 160;
/** Pas possibles d'une graduation, en secondes. Au-delà d'un mois, l'axe compte en années. */
const PAS = [1, 5, 15, 30, 60, 300, 900, 1800, 3600, 10_800, 21_600, 43_200, 86_400, 172_800, 604_800, 1_209_600];
const deux = (n: number) => String(n).padStart(2, "0");

export function graduations(debut: number, fin: number, largeur: number): [number, string][] {
  const places = Math.max(2, Math.floor(largeur / 110));
  const secondes = (fin - debut) / 1000;
  const pas = PAS.find((p) => secondes / p <= places);
  if (pas) {
    const vues: [number, string][] = [];
    for (let t = Math.ceil(debut / 1000 / pas) * pas * 1000; t <= fin; t += pas * 1000) {
      const d = new Date(t);
      const jour = `${deux(d.getUTCDate())}/${deux(d.getUTCMonth() + 1)}`;
      const heure = `${deux(d.getUTCHours())}:${deux(d.getUTCMinutes())}`;
      vues.push([
        t,
        pas >= 86_400 ? `${jour}/${d.getUTCFullYear()}` : pas < 60 ? `${heure}:${deux(d.getUTCSeconds())}` : pas >= 3600 && heure === "00:00" ? jour : heure,
      ]);
    }
    return vues;
  }
  const mois = (d: number) => new Date(d).getUTCFullYear() * 12 + new Date(d).getUTCMonth();
  const ecart = [1, 2, 3, 6, 12, 24, 60, 120, 240, 600, 1200, 2400, 6000, 12_000, 60_000].find(
    (p) => (mois(fin) - mois(debut)) / p <= places,
  )!;
  const vues: [number, string][] = [];
  for (let m = Math.ceil(mois(debut) / ecart) * ecart; m <= mois(fin); m += ecart) {
    const d = new Date(0);
    d.setUTCFullYear(Math.floor(m / 12), m % 12, 1);
    if (d.getTime() >= debut) vues.push([d.getTime(), ecart < 12 ? `${deux((m % 12) + 1)}/${m / 12 | 0}` : String(m / 12 | 0)]);
  }
  return vues;
}

/** Quand les constats se concentrent, outil par outil. Un cadre tracé à la souris choisit une
 * période ; au clavier, les champs de date de la chronologie font la même chose. */
export function Bande(props: {
  affaire: string;
  /** Filtres de la chronologie, déjà écrits pour le service. */
  filtres?: Record<string, string>;
  /** Change quand une analyse finit : la bande est relue. */
  version?: unknown;
  choisir?: (debut: string, fin: string) => void;
}) {
  const { affaire, choisir, version } = props;
  const demande = new URLSearchParams(props.filtres).toString();
  const [vue, setVue] = useState<Densite>();
  const [erreur, setErreur] = useState<string>();
  const [tout, setTout] = useState(false);
  const [largeur, setLargeur] = useState(0);
  const [survol, setSurvol] = useState<number>();
  const [depart, setDepart] = useState<number>();
  const trace = useRef<HTMLDivElement>(null);

  useEffect(() => {
    let actuel = true;
    const minuterie = setTimeout(() => {
      const adresse = `/chronologie/densite?affaire=${affaire}&tranches=${TRANCHES}&tout=${tout}&${demande}`;
      appeler<Densite>("GET", adresse).then(
        (r) => actuel && (setVue(r), setErreur(undefined)),
        (e: Error) => actuel && setErreur(e.message),
      );
    }, 300);
    return () => {
      actuel = false;
      clearTimeout(minuterie);
    };
  }, [affaire, demande, tout, version]);

  const visible = !!vue?.debut;
  useEffect(() => {
    if (!trace.current) return;
    const suivi = new ResizeObserver(([e]) => e && setLargeur(e.contentRect.width));
    suivi.observe(trace.current);
    return () => suivi.disconnect();
  }, [visible]);

  if (erreur) return <Erreur message={erreur} />;
  if (!vue?.debut || !vue.fin) return null;
  const debut = Date.parse(vue.debut);
  const fin = Date.parse(vue.fin);
  const pas = largeur / TRANCHES;
  const instant = (tranche: number) => new Date(debut + ((fin - debut) * tranche) / TRANCHES);
  const graves = Array.from({ length: TRANCHES }, (_, i) =>
    vue.sources.reduce((somme, s) => somme + (s.graves[i] ?? 0), 0),
  );
  const lignes = [
    ...(graves.some(Boolean) ? [{ nom: "Alertes graves", nombres: graves, classe: "grave" }] : []),
    ...vue.sources.map((s) => ({ nom: nommerOutil(s.outil), nombres: s.nombres, classe: "nombre" })),
  ];
  const bas = lignes.length * LIGNE;
  const placer = (e: PointerEvent<HTMLDivElement>) => {
    const x = e.clientX - e.currentTarget.getBoundingClientRect().left;
    return Math.max(0, Math.min(TRANCHES - 1, Math.floor(x / pas)));
  };
  const cadre =
    depart !== undefined && survol !== undefined
      ? ([Math.min(depart, survol), Math.max(depart, survol) + 1] as const)
      : undefined;

  return (
    <>
      <div className={choisir ? "bande reglable" : "bande"}>
        <div className="corps">
          <ul className="noms" aria-hidden="true">
            {lignes.map((l) => (
              <li key={l.nom}>{l.nom}</li>
            ))}
          </ul>
          <div
            className="trace"
            ref={trace}
            onPointerMove={(e) => setSurvol(placer(e))}
            onPointerLeave={() => depart === undefined && setSurvol(undefined)}
            onPointerDown={(e) => {
              if (!choisir || e.button !== 0) return;
              e.currentTarget.setPointerCapture(e.pointerId);
              setDepart(placer(e));
              setSurvol(placer(e));
            }}
            onPointerCancel={() => setDepart(undefined)}
            onPointerUp={() => {
              // Un simple clic ne choisit rien : il serait trop facile de zoomer sans le vouloir.
              if (cadre && cadre[1] - cadre[0] > 1)
                choisir?.(ecrireInstant(instant(cadre[0])), ecrireInstant(instant(cadre[1])));
              setDepart(undefined);
              setSurvol(undefined);
            }}
          >
            <svg
              height={bas + AXE}
              role="img"
              aria-label={`Répartition de ${vue.total.toLocaleString("fr")} constats, de ${ecrireInstant(instant(0))} à ${ecrireInstant(instant(TRANCHES))} UTC`}
            >
              {graduations(debut, fin, largeur).map(([t, nom]) => {
                const x = ((t - debut) / (fin - debut)) * largeur;
                return (
                  <g key={t}>
                    <line x1={x} x2={x} y1={0} y2={bas + 5} />
                    <text x={x} y={bas + 18} textAnchor={x < 30 ? "start" : x > largeur - 40 ? "end" : "middle"}>
                      {nom}
                    </text>
                  </g>
                );
              })}
              {lignes.map((l, rang) => {
                const maximum = Math.sqrt(Math.max(1, ...l.nombres));
                const sol = (rang + 1) * LIGNE;
                return (
                  <g key={l.nom}>
                    <line x1={0} x2={largeur} y1={sol} y2={sol} />
                    {l.nombres.map((n, i) => {
                      const haut = n ? Math.max(3, (Math.sqrt(n) / maximum) * (LIGNE - 6)) : 0;
                      return (
                        <rect
                          key={i}
                          className={l.classe}
                          x={i * pas}
                          width={Math.max(1, pas - 1.5)}
                          y={sol - haut}
                          height={haut}
                        />
                      );
                    })}
                  </g>
                );
              })}
              {cadre ? (
                <rect className="choisie" x={cadre[0] * pas} width={(cadre[1] - cadre[0]) * pas} y={0} height={bas} />
              ) : (
                survol !== undefined && (
                  <line className="viseur" x1={(survol + 0.5) * pas} x2={(survol + 0.5) * pas} y1={0} y2={bas} />
                )
              )}
            </svg>
            {survol !== undefined && (
              <div
                className="bulle"
                style={
                  survol < TRANCHES / 2
                    ? { left: survol * pas }
                    : { right: largeur - (survol + 1) * pas }
                }
              >
                {ecrireInstant(instant(cadre?.[0] ?? survol))}
                <br />
                au {ecrireInstant(instant(cadre?.[1] ?? survol + 1))}
                <dl>
                  {lignes.map((l) => {
                    const n = l.nombres
                      .slice(cadre?.[0] ?? survol, cadre?.[1] ?? survol + 1)
                      .reduce((a, b) => a + b, 0);
                    return (
                      n > 0 && (
                        <div key={l.nom} style={{ display: "contents" }}>
                          <dt>{l.nom}</dt>
                          <dd>{n.toLocaleString("fr")}</dd>
                        </div>
                      )
                    );
                  })}
                </dl>
              </div>
            )}
          </div>
        </div>
      </div>
      <div className="boutons">
        <small>
          Heures en UTC. Chaque ligne a sa propre échelle, resserrée pour que les faits rares se
          voient.{choisir && " Tracez un cadre pour choisir une période."}
        </small>
        {vue.hors > 0 && (
          <small>
            {vue.hors.toLocaleString("fr")} {vue.hors > 1 ? "constats sont datés" : "constat est daté"}{" "}
            loin de cette période.
          </small>
        )}
        {(vue.hors > 0 || tout) && (
          <button className="discret" onClick={() => setTout(!tout)}>
            {tout ? "Resserrer la période" : "Montrer toutes les dates"}
          </button>
        )}
      </div>
    </>
  );
}
