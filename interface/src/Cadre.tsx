import { LogOut, Menu, MonitorOff, Moon, PanelLeftClose, PanelLeftOpen, Search, Sun } from "lucide-react";
import { type ReactNode, useEffect, useState } from "react";
import { Annonces, annoncer, Icone, useFenetre } from "./composants";
import { appeler, keycloak, type Moi } from "./service";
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

/** Qui est connecté, le thème et la déconnexion, au bas du menu. */
function Compte({ moi }: { moi: Moi }) {
  const [theme, changerTheme] = useTheme();
  const suite = theme === "nuit" ? "Passer en clair" : "Passer en sombre";
  const [oubli, setOubli] = useState(false);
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
      {!moi.roles.includes("administrateur") && (
        <button className="nu" aria-label="Oublier mes appareils de confiance" title="Oublier mes appareils de confiance" onClick={() => setOubli(true)}>
          <Icone de={MonitorOff} />
        </button>
      )}
      <button
        className="nu"
        aria-label="Se déconnecter"
        title="Se déconnecter"
        onClick={() => keycloak.logout()}
      >
        <Icone de={LogOut} />
      </button>
      {oubli && <OublierAppareils fermer={() => setOubli(false)} />}
    </div>
  );
}

/** Chacun retire ses propres appareils, sans attendre l'administrateur : cela redemande seulement le code. */
function OublierAppareils({ fermer }: { fermer: () => void }) {
  const { boite, onClose } = useFenetre(fermer);
  async function oublier() {
    boite.current?.close();
    try {
      await appeler("POST", "/administration/mon-compte/retrait-appareils");
    } catch (e) {
      annoncer("incident", (e as Error).message);
      return;
    }
    // La session est fermée sur le serveur : la page de connexion s'ouvre.
    await keycloak.login();
  }
  return (
    <dialog ref={boite} onClose={onClose} aria-labelledby="oubli-question">
      <h2 id="oubli-question">Oublier tous vos appareils de confiance ?</h2>
      <p className="aide">
        Pour un ordinateur perdu, prêté ou rendu. Vous êtes déconnecté partout, et le code de votre téléphone est demandé à la
        prochaine connexion. Le retrait est inscrit au journal.
      </p>
      <div className="boutons">
        <button autoFocus onClick={oublier}>Oublier mes appareils</button>
        <button type="button" className="discret" onClick={() => boite.current?.close()}>
          Annuler
        </button>
      </div>
    </dialog>
  );
}
