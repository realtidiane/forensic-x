/** L'empreinte SHA-256 dessinée comme une empreinte digitale.
 *
 * Seize crêtes de seize secteurs : 256 secteurs pour les 256 bits, du cœur vers le bord. Un bit à 1 est
 * une crête marquée, un bit à 0 une crête pâle. Les mêmes octets courbent les lignes : deux fichiers
 * différents n'ont ni la même texture, ni la même forme. */

export const CRETES = 16;
const SECTEURS = 16;
export const COTE = 200;
const CENTRE = COTE / 2;
const TOUR = Math.PI * 2;

export interface Dessin {
  /** Les crêtes entières, pâles : une par rang, `entre` de plus entre deux rangs. */
  fond: string[];
  /** Les arcs des bits à 1, par rang. */
  marques: string[];
  /** Là où une crête s'arrête : les points que relève un expert. */
  minuties: { x: number; y: number; rang: number }[];
}

export function dessiner(sha256: string, entre = 0): Dessin {
  const octets = sha256.match(/../g)?.map((o) => parseInt(o, 16)) ?? [];
  const lire = (i: number) => (octets[i % 32] ?? 0) / 255;
  const ondes = [1, 2, 3, 4, 5].map((j) => ({
    j,
    force: (0.035 + 0.075 * lire(j * 3)) / Math.sqrt(j),
    phase: lire(j * 3 + 1) * TOUR,
    torsion: (lire(j * 3 + 2) - 0.5) * 2.4,
  }));
  // Le cœur d'un doigt n'est pas au milieu : les crêtes du haut s'espacent en arches.
  const coeur = { x: (lire(20) - 0.5) * 12, y: 13 + lire(21) * 6 };
  const point = (r: number, a: number) => {
    let rayon = 1;
    for (const o of ondes) rayon += o.force * Math.cos(o.j * a + o.phase + o.torsion * r) * (0.35 + 0.65 * Math.sin(Math.PI * Math.min(1, r * 0.95)));
    const R = r * rayon;
    const glisse = 1 - r ** 1.4;
    return [CENTRE + coeur.x * glisse + Math.cos(a) * R * 78, CENTRE + coeur.y * glisse + Math.sin(a) * R * 96] as const;
  };
  const arc = (r: number, de: number, a: number) => {
    const pas = Math.max(3, Math.ceil(((a - de) / TOUR) * (18 + 54 * r) * (entre ? 3 : 1)));
    return Array.from({ length: pas + 1 }, (_, i) => {
      const [x, y] = point(r, de + ((a - de) * i) / pas);
      return `${i ? "L" : "M"}${x.toFixed(1)} ${y.toFixed(1)}`;
    }).join("");
  };
  const rayonDe = (rang: number) => 0.055 + (rang / (CRETES - 1)) * 0.925;
  const fond: string[] = [];
  for (let i = 0; i <= (CRETES - 1) * (entre + 1); i++) fond.push(`${arc(rayonDe(i / (entre + 1)), 0, TOUR)}Z`);
  const marques: string[] = [];
  const minuties: Dessin["minuties"] = [];
  for (let rang = 0; rang < CRETES; rang++) {
    const bits = ((octets[rang * 2] ?? 0) << 8) | (octets[rang * 2 + 1] ?? 0);
    const un = (s: number) => (bits >> (SECTEURS - 1 - ((s + SECTEURS) % SECTEURS))) & 1;
    const r = rayonDe(rang);
    const decale = lire(rang + 7) * TOUR;
    const angle = (s: number) => decale + (s / SECTEURS) * TOUR;
    if (bits === 0xffff) {
      marques.push(`${arc(r, 0, TOUR)}Z`);
      continue;
    }
    let trace = "";
    for (let s = 0; s < SECTEURS; s++) {
      if (!un(s) || un(s - 1)) continue;
      let n = 1;
      while (un(s + n)) n++;
      trace += arc(r, angle(s) + 0.03, angle(s + n) - 0.03);
      if (rang > 1 && n >= 4) {
        const [x, y] = point(r, angle(s + n) - 0.03);
        minuties.push({ x, y, rang });
      }
    }
    marques.push(trace);
  }
  return { fond, marques, minuties };
}
