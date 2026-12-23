import { useState } from "react";

type Theme = "nuit" | "jour";
const CLE = "forensicx-theme";

/** À lire avant le premier affichage : l'écran ne doit pas changer de couleur en s'ouvrant. */
export const appliquerTheme = (theme = localStorage.getItem(CLE)): Theme =>
  (document.documentElement.dataset.theme = theme === "jour" ? "jour" : "nuit") as Theme;

export function useTheme(): [Theme, () => void] {
  const [theme, setTheme] = useState<Theme>(() => appliquerTheme());
  return [
    theme,
    () => {
      const suivant = theme === "nuit" ? "jour" : "nuit";
      localStorage.setItem(CLE, suivant);
      setTheme(appliquerTheme(suivant));
    },
  ];
}
