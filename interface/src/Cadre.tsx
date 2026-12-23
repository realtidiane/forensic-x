import { LogOut, Menu, Moon, Search, Sun } from "lucide-react";
import { type ReactNode, useEffect, useState } from "react";
import { Annonces, Icone } from "./composants";
import { keycloak, type Moi } from "./service";
import { useTheme } from "./theme";

/** Une étape du fil : la dernière est l'écran affiché, les autres mènent plus haut. */
export interface Etape {
  nom: string;
  vers?: string;
  /** Une référence d'affaire, écrite comme sur l'étiquette d'un scellé. */
  reference?: boolean;
}

/** L'enveloppe de tous les écrans : menu, fil, recherche, notifications. */
export function Cadre(props: {
  moi: Moi;
  /** Les rubriques du menu, chacune un « nav ». */
  menu: ReactNode;
  fil: Etape[];
  chercher?: () => void;
  children: ReactNode;
}) {
  const [deplie, setDeplie] = useState(false);
  useEffect(() => {
    const replier = () => setDeplie(false);
    window.addEventListener("hashchange", replier);
    return () => window.removeEventListener("hashchange", replier);
  }, []);
  return (
    <div className="cadre">
      <header className={deplie ? "rail deplie" : "rail"}>
        <div className="tete">
          <a href="#" className="marque">
            <img src="/icone.svg" alt="" width="22" height="22" />
            FORENSIC-X
          </a>
          <button className="nu ouvrir-menu" aria-expanded={deplie} onClick={() => setDeplie(!deplie)}>
            <Icone de={Menu} />
            Menu
          </button>
        </div>
        <div className="rubriques">{props.menu}</div>
        <Compte moi={props.moi} />
      </header>
      <div className="colonne">
        <div className="entete">
          <nav className="fil" aria-label="Fil d'Ariane">
            <ol>
              {props.fil.map((e, i) => (
                <li
                  key={e.nom}
                  className={e.reference ? "mono preuve" : undefined}
                  aria-current={i === props.fil.length - 1 ? "page" : undefined}
                >
                  {e.vers && i < props.fil.length - 1 ? <a href={e.vers}>{e.nom}</a> : e.nom}
                </li>
              ))}
            </ol>
          </nav>
          {props.chercher && (
            <button className="chercher" onClick={props.chercher}>
              <Icone de={Search} />
              Aller à, chercher…
              <kbd>Ctrl K</kbd>
            </button>
          )}
        </div>
        <main>{props.children}</main>
      </div>
      <Annonces />
    </div>
  );
}

/** Qui est connecté, le thème et la déconnexion, au bas du menu. */
function Compte({ moi }: { moi: Moi }) {
  const [theme, changerTheme] = useTheme();
  const suite = theme === "nuit" ? "Passer en clair" : "Passer en sombre";
  return (
    <div className="compte">
      <span className="initiales" aria-hidden="true">
        {moi.nom.split(/\s+/).map((m) => m[0]).join("").slice(0, 2).toUpperCase()}
      </span>
      <span>
        {moi.nom}
        <small>{moi.roles.join(", ")}</small>
      </span>
      <button className="nu" aria-label={suite} title={suite} onClick={changerTheme}>
        <Icone de={theme === "nuit" ? Sun : Moon} />
      </button>
      <button
        className="nu"
        aria-label="Se déconnecter"
        title="Se déconnecter"
        onClick={() => keycloak.logout()}
      >
        <Icone de={LogOut} />
      </button>
    </div>
  );
}
