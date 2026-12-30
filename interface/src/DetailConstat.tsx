import { X } from "lucide-react";
import type { ReactNode } from "react";
import { instant, nommerOutil, nommerType } from "./Analyses";
import { Gravite, Icone } from "./composants";
import { Citer } from "./Rapport";
import type { ConstatDate } from "./service";

/** Les noms de champs que « mettre une majuscule et ôter les tirets » n'écrit pas bien. */
const libelles: Record<string, string> = {
  pid: "PID", pid_parent: "PID parent", details: "Détails", regle: "Règle", regles: "Règles", capacites: "Capacités", gravite: "Gravité",
  evenement: "Événement", methode: "Méthode", editeur: "Éditeur", cree_le: "Créé le", modifie_le: "Modifié le",
  ligne_de_commande: "Commande", dans_la_liste_active: "Liste active", efface: "Effacé", etat: "État",
  resume: "Résumé", bibliotheque: "Bibliothèque", numero_de_serie: "Numéro de série", auteurs_de_la_regle: "Auteurs de la règle",
  adresse_locale: "Adresse locale", octets_envoyes: "Octets envoyés", octets_recus: "Octets reçus",
  octets_manquants: "Octets manquants", recupere: "Récupéré", desactive: "Désactivé", cachee: "Cachée",
  heure_locale: "Heure locale", nom_affiche: "Nom affiché", entree_reutilisee: "Entrée réutilisée",
  formate_le: "Formaté le", effaces_avant_formatage: "Fichiers effacés plus vieux", derniere_gravure: "Dernière gravure", debut: "Début",
  date_declaree: "Date déclarée", a: "À", cc: "Copie à", cci: "Copie cachée à", piece: "Pièce", pieces: "Pièces jointes",
  envoye_le: "Envoyé le", recu_le: "Reçu le", boite: "Boîte", duree_s: "Durée (secondes)", numero: "Numéro",
  extension_trompeuse: "Nom trompeur", modifie_par: "Modifié par", societe: "Société", imprime_le: "Imprimé le",
  revisions: "Révisions", texte_coupe: "Texte coupé", chemin_origine: "Chemin d'origine", cliche_du: "Copie de Windows du",
  serie_du_volume: "Série du volume", cible_creee_le: "Cible créée le", cible_modifiee_le: "Cible modifiée le",
  premiere_ouverture: "Première ouverture", entree: "Entrée", adresse_ip: "Adresse IP", coordonnees: "Coordonnées",
  repondu: "Répondu", partage: "Partagé", vu_le: "Vu le", installe_le: "Installé le", sid: "SID", appareil: "Appareil",
  courriel_sujet: "Joint au courriel", courriel_de: "Courriel de", courriel_date: "Courriel du", sha256: "SHA-256", sha1: "SHA-1", md5: "MD5", reponse: "Réponse",
};
const libeller = (cle: string) =>
  libelles[cle] ?? cle.charAt(0).toUpperCase() + cle.slice(1).replaceAll("_", " ");
const ecrire = (v: string | number | boolean) =>
  typeof v === "boolean" ? (v ? "oui" : "non") : String(v);

/** Tout ce qu'un moteur a relevé pour un constat, et d'où il l'a lu. */
export function DetailConstat(props: {
  constat: ConstatDate;
  preuve: string;
  fermer: () => void;
  children?: ReactNode;
}) {
  const { constat: c } = props;
  const champs = Object.entries(c.donnees).filter(
    (d): d is [string, string | number | boolean] => d[1] !== null && d[1] !== "" && d[0] !== "gravite",
  );
  return (
    <aside className="detail glissant" aria-label={`Détail du constat ${c.numero}`}>
      <header>
        <div>
          {c.donnees.gravite && <Gravite code={String(c.donnees.gravite)} />}
          <h2>
            {nommerType(c.type)}, constat {c.numero}
          </h2>
        </div>
        <button className="nu" aria-label="Fermer le détail" onClick={props.fermer}>
          <Icone de={X} />
        </button>
      </header>
      <div className="boutons">
        <Citer constat={c} />
        {props.children}
      </div>
      <dl className="fiche-dl">
        {c.date && (
          <>
            <dt>Date (UTC)</dt>
            <dd className="mono">{instant(c.date)}</dd>
          </>
        )}
        {c.date !== c.date_origine && (
          <>
            <dt>Heure d'origine</dt>
            <dd className="mono">{instant(c.date_origine)}</dd>
          </>
        )}
        {champs.map(([cle, valeur]) => (
          <div key={cle} style={{ display: "contents" }}>
            <dt>{libeller(cle)}</dt>
            <dd className="mono">{ecrire(valeur)}</dd>
          </div>
        ))}
      </dl>
      <section>
        <h3>D'où il vient</h3>
        <dl className="fiche-dl">
          <dt>Preuve</dt>
          <dd className="mono preuve">{props.preuve}</dd>
          <dt>Moteur</dt>
          <dd>{nommerOutil(c.outil)}</dd>
          <dt>Sortie brute</dt>
          <dd className="mono">
            {c.sources.map((s) => `${s.fichier}, ligne ${s.ligne}`).join("\n")}
          </dd>
        </dl>
      </section>
    </aside>
  );
}
