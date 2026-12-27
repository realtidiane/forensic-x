import { LayoutDashboard, MonitorSmartphone, ScrollText, UserPlus, Users } from "lucide-react";
import { useEffect, useState } from "react";
import { Cadre } from "../Cadre";
import { Icone } from "../composants";
import { glisser } from "../mouvement";
import type { Moi } from "../service";
import { Comptes, FicheCompte, NouveauCompte, Sessions } from "./Comptes";
import { MonCompte } from "./MonCompte";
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
export function Administration({ moi, relireMoi }: { moi: Moi; relireMoi: () => Promise<void> }) {
  const [ancre, setAncre] = useState(lireAncre);
  useEffect(() => {
    const suivre = () => {
      glisser(() => setAncre(lireAncre()));
      window.scrollTo(0, 0);
    };
    window.addEventListener("hashchange", suivre);
    return () => window.removeEventListener("hashchange", suivre);
  }, []);
  const [personne, setPersonne] = useState<{ sujet: string; nom: string }>();
  const [page = "", sujet] = ancre.split("/");
  const nom = pages.find((p) => p.ancre === page)?.nom ?? (page === "mon-compte" ? "Mon compte" : "Page inconnue");
  return (
    <Cadre
      regie
      moi={moi}
      fil={[
        { nom: "Administration", vers: "#" },
        ...(sujet ? [{ nom, vers: `#${page}` }, { nom: personne?.sujet === sujet ? personne.nom : "Fiche" }] : [{ nom }]),
      ]}
      menu={
        <nav aria-label="Administration">
          <h2>Administration</h2>
          {pages.map((p) => (
            <a key={p.ancre} href={`#${p.ancre}`} aria-current={page === p.ancre ? "page" : undefined}>
              <Icone de={p.icone} />
              {p.nom}
            </a>
          ))}
        </nav>
      }
    >
      <div className="vue" key={ancre}>
        {page === "" ? (
          <Tableau />
        ) : page === "comptes" && sujet ? (
          <FicheCompte key={sujet} sujet={sujet} moi={moi.sujet} annoncerNom={setPersonne} />
        ) : page === "comptes" ? (
          <Comptes />
        ) : page === "nouveau-compte" ? (
          <NouveauCompte />
        ) : page === "sessions" ? (
          <Sessions moi={moi.sujet} />
        ) : page === "journal" ? (
          <PageJournal />
        ) : page === "mon-compte" ? (
          <MonCompte relireMoi={relireMoi} />
        ) : (
          <p className="vide">
            Cette page n'existe pas. <a href="#">Revenir au tableau de bord</a>
          </p>
        )}
      </div>
    </Cadre>
  );
}
