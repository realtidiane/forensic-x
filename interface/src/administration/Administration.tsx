import { LayoutDashboard, Menu, MonitorSmartphone, ScrollText, UserPlus, Users } from "lucide-react";
import { useEffect, useState } from "react";
import { PiedDeRail } from "../Application";
import { Annonces, Icone } from "../composants";
import type { Moi } from "../service";
import { Comptes, FicheCompte, NouveauCompte, Sessions } from "./Comptes";
import { PageJournal } from "./Journal";
import { Tableau } from "./Tableau";
import "./administration.css";

const pages = [
  { nom: "Tableau de bord", ancre: "", icone: LayoutDashboard },
  { nom: "Comptes", ancre: "comptes", icone: Users },
  { nom: "Créer un compte", ancre: "nouveau-compte", icone: UserPlus },
  { nom: "Sessions ouvertes", ancre: "sessions", icone: MonitorSmartphone },
  { nom: "Journal des comptes", ancre: "journal", icone: ScrollText },
];
const lireAncre = () => window.location.hash.slice(1);

/** Remplace l'espace des affaires : ce compte n'en ouvre aucune, et le registre le lui refuse. */
export function Administration({ moi }: { moi: Moi }) {
  const [ancre, setAncre] = useState(lireAncre);
  const [deplie, setDeplie] = useState(false);
  useEffect(() => {
    const suivre = () => {
      setAncre(lireAncre());
      setDeplie(false);
      window.scrollTo(0, 0);
    };
    window.addEventListener("hashchange", suivre);
    return () => window.removeEventListener("hashchange", suivre);
  }, []);
  const [page = "", sujet] = ancre.split("/");
  return (
    <div className="cadre">
      <header className={deplie ? "rail deplie" : "rail"}>
        <div className="tete">
          <a href="#" className="marque">
            <img src="/icone.svg" alt="" width="26" height="26" />
            FORENSIC-X
          </a>
          <button className="nu ouvrir-menu" aria-expanded={deplie} onClick={() => setDeplie(!deplie)}>
            <Icone de={Menu} />
            Menu
          </button>
        </div>
        <nav className="menu affaires" aria-label="Administration">
          <div>
            <h2>Administration</h2>
          </div>
          {pages.map((p) => (
            <a key={p.ancre} href={`#${p.ancre}`} aria-current={page === p.ancre ? "page" : undefined}>
              <Icone de={p.icone} />
              {p.nom}
            </a>
          ))}
        </nav>
        <PiedDeRail moi={moi} />
      </header>
      <main>
        {page === "" ? (
          <Tableau />
        ) : page === "comptes" && sujet ? (
          <FicheCompte key={sujet} sujet={sujet} moi={moi.sujet} />
        ) : page === "comptes" ? (
          <Comptes />
        ) : page === "nouveau-compte" ? (
          <NouveauCompte />
        ) : page === "sessions" ? (
          <Sessions moi={moi.sujet} />
        ) : page === "journal" ? (
          <PageJournal />
        ) : (
          <p className="vide">
            Cette page n'existe pas. <a href="#">Revenir au tableau de bord</a>
          </p>
        )}
      </main>
      <Annonces />
    </div>
  );
}
