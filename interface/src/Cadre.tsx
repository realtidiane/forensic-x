import { LogOut, Menu, Moon, PanelLeftClose, PanelLeftOpen, Search, Sun } from "lucide-react";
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
  /** L'administration : ses rubriques sont en haut, et l'écran prend toute la largeur. */
  regie?: boolean;
  children: ReactNode;
}) {
  const [deplie, setDeplie] = useState(false);
  const [reduit, setReduit] = useState(() => { try { return localStorage.getItem("forensicx-menu") === "reduit"; } catch { return false; } });
  const [etiquette, setEtiquette] = useState<{ haut: number; nom: string }>();
  const nommer = (e: { target: EventTarget }) => {
    const lien = (e.target as HTMLElement).closest<HTMLElement>("[data-nom]");
    const boite = lien?.getBoundingClientRect();
    setEtiquette(lien && boite ? { haut: boite.top + boite.height / 2, nom: lien.dataset.nom ?? "" } : undefined);
  };
  useEffect(() => {
    const replier = () => setDeplie(false);
    window.addEventListener("hashchange", replier);
    return () => window.removeEventListener("hashchange", replier);
  }, []);
  return (
    <div className={props.regie ? "cadre regie" : reduit ? "cadre reduit" : "cadre"}>
      <header className={deplie ? "rail deplie" : "rail"}>
        <div className="tete">
          <a href="#" className="marque">
            <img src="/icone.svg" alt="" width="22" height="22" />
            <span className="nom">FORENSIC-X</span>
          </a>
          <button className="nu ouvrir-menu" aria-expanded={deplie} onClick={() => setDeplie(!deplie)}>
            <Icone de={Menu} />
            Menu
          </button>
        </div>
        <div className="rubriques" onPointerOver={nommer} onPointerLeave={() => setEtiquette(undefined)} onFocus={nommer} onBlur={() => setEtiquette(undefined)}>
          {props.menu}
        </div>
        {reduit && !props.regie && etiquette && (
          <span className="etiquette-menu" style={{ top: etiquette.haut }} aria-hidden="true">
            {etiquette.nom}
          </span>
        )}
        <Compte moi={props.moi} />
      </header>
      <div className="colonne">
        {/* En haut, la rubrique choisie dit déjà où l'on est : le fil ne sert qu'à remonter d'une fiche. */}
        {(!props.regie || props.fil.length > 2) && <div className="entete">
          {!props.regie && <button
            className="nu reduire"
            aria-label={reduit ? "Élargir le menu" : "Réduire le menu"}
            title={reduit ? "Élargir le menu" : "Réduire le menu"}
            onClick={() => {
              try { localStorage.setItem("forensicx-menu", reduit ? "large" : "reduit"); } catch { /* le choix vaut pour cette visite */ }
              setReduit(!reduit);
            }}
          >
            <Icone de={reduit ? PanelLeftOpen : PanelLeftClose} />
          </button>}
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
        </div>}
        <main>{props.children}</main>
      </div>
      <Annonces />
    </div>
  );
}

/** Qui est connecté et son compte, le thème et la déconnexion, au bas du menu. */
function Compte({ moi }: { moi: Moi }) {
  const [theme, changerTheme] = useTheme();
  const suite = theme === "nuit" ? "Passer en clair" : "Passer en sombre";
  return (
    <div className="compte">
      <a href="#mon-compte" className="moi" title={`Mon compte (${moi.roles.join(", ") || "aucun rôle"})`} aria-label={`Mon compte, ${moi.nom}`}>
        <span className="initiales" aria-hidden="true">
          {moi.nom.split(/\s+/).map((m) => m[0]).join("").slice(0, 2).toUpperCase()}
        </span>
        <span className="qui">
          {moi.nom}
          <small>Mon compte</small>
        </span>
      </a>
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
