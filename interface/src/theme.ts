import { useState } from "react";
import { glisser } from "./mouvement";

type Theme = "nuit" | "jour";
const CLE = "forensicx-theme";

/** À lire avant le premier affichage : l'écran ne doit pas changer de couleur en s'ouvrant. */
let choisi: string | null = null;
try { choisi = localStorage.getItem(CLE); } catch { /* sans mémoire, on part du sombre */ }
export const appliquerTheme = (theme = choisi): Theme =>
  (document.documentElement.dataset.theme = theme === "jour" ? "jour" : "nuit") as Theme;

export function useTheme(): [Theme, () => void] {
  const [theme, setTheme] = useState<Theme>(() => appliquerTheme());
  return [
    theme,
    () => {
      const suivant = theme === "nuit" ? "jour" : "nuit";
      choisi = suivant;
      try { localStorage.setItem(CLE, suivant); } catch { /* le choix vaut pour cette visite */ }
      glisser(() => setTheme(appliquerTheme(suivant)), "theme");
    },
  ];
}
