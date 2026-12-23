import { useCallback, useEffect, useRef, useState } from "react";
import { nommerOutil } from "./Analyses";
import { annoncer, compterGraves } from "./composants";
import { type Activite, appeler } from "./service";

/** Suit les analyses de toutes les affaires et annonce celles qui finissent. */
export function useActivite() {
  const [activite, setActivite] = useState<Activite>();
  const [erreur, setErreur] = useState<string>();
  const attendues = useRef(new Set<string>());

  const charger = useCallback(async () => {
    try {
      const vue = await appeler<Activite>("GET", "/analyses/activite");
      for (const a of vue.recentes)
        if (a.finie_le && attendues.current.has(a.id) && a.etat !== "annulee") {
          const graves = compterGraves(a.gravites);
          annoncer(
            a.etat === "echouee" ? "incident" : "succes",
            <>
              <strong>{nommerOutil(a.outil)}</strong>{" "}
              {a.etat === "echouee"
                ? "n'a pas pu finir son analyse."
                : graves > 0
                  ? `a fini et signale ${graves.toLocaleString("fr")} ${graves > 1 ? "alertes graves" : "alerte grave"}.`
                  : "a fini son analyse."}{" "}
              <a href={`#${a.affaire_id}/analyses${a.constats ? `/${a.id}` : ""}`}>Ouvrir</a>
            </>,
          );
        }
      attendues.current = new Set(vue.recentes.filter((a) => !a.finie_le).map((a) => a.id));
      setActivite(vue);
      setErreur(undefined);
    } catch (e) {
      setErreur((e as Error).message);
    }
  }, []);

  const actives = !!activite?.recentes.some((a) => !a.finie_le);
  useEffect(() => void charger(), [charger]);
  useEffect(() => {
    // Un onglet caché ne demande rien ; il se remet à jour quand on y revient.
    const lire = () => void (document.hidden || charger());
    const minuterie = setInterval(lire, actives ? 4000 : 30_000);
    document.addEventListener("visibilitychange", lire);
    return () => {
      clearInterval(minuterie);
      document.removeEventListener("visibilitychange", lire);
    };
  }, [actives, charger]);
  return { activite, erreur, charger };
}
