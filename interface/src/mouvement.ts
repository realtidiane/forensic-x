import { flushSync } from "react-dom";

/** Change l'écran en gardant un lien visible entre l'avant et l'après : le navigateur fond l'un dans l'autre et
 * fait glisser ce qui porte le même nom des deux côtés (`view-transition-name`, dans la feuille de style).
 * Sans cette fonction du navigateur, ou si la personne réduit les animations, le changement est immédiat. */
export function glisser(changer: () => void, genre = "") {
  if (!document.startViewTransition || document.hidden || matchMedia("(prefers-reduced-motion: reduce)").matches)
    return changer();
  if (genre) document.documentElement.dataset.passage = genre;
  const passage = document.startViewTransition(() => flushSync(changer));
  // Un second changement pendant le premier l'interrompt : l'écran est juste, il n'y a rien à dire.
  passage.ready.catch(() => undefined);
  void passage.finished.finally(() => delete document.documentElement.dataset.passage).catch(() => undefined);
}
