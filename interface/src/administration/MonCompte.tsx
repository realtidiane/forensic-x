import { KeyRound, MonitorOff, Smartphone } from "lucide-react";
import { type FormEvent, useEffect, useState } from "react";
import { annoncer, Attente, Champ, Erreur, Icone, Panneau, Titre, useFenetre, valeurs } from "../composants";
import { formaterDate } from "../format";
import { appeler, keycloak, prendreRetour } from "../service";
import { useLecture } from "./outils";
import { ListeAppareils, ListeConnexions, ListeSessions } from "./Passages";
import type { CompteDetail, Suite } from "./types";
import "./administration.css";

const CHEMIN = "/administration/mon-compte";

/** Fait une action sur son propre compte et dit ce qu'il en est. Rend vrai si elle est faite. */
async function agir(methode: string, chemin: string, fait: string, corps?: unknown): Promise<boolean> {
  try {
    const suite = await appeler<Suite>(methode, chemin, corps);
    if (suite.avertissement) annoncer("incident", suite.avertissement);
    annoncer("succes", fait);
    return true;
  } catch (e) {
    annoncer("incident", (e as Error).message);
    return false;
  }
}

/** Ce que chacun change lui-même. Le mot de passe et le code se changent sur la page de connexion :
 * ils ne passent jamais par cette application. */
export function MonCompte({ relireMoi }: { relireMoi: () => Promise<void> }) {
  const { donnees: c, erreur, charger } = useLecture<CompteDetail>(CHEMIN);
  const [oubli, setOubli] = useState(false);
  const [enCours, setEnCours] = useState(false);

  async function finirRemplacement() {
    setEnCours(true);
    await agir("POST", `${CHEMIN}/remplacement-telephone`, "Le nouveau téléphone remplace l'ancien.");
    await charger();
    setEnCours(false);
  }
  useEffect(() => {
    const retour = prendreRetour();
    if (retour?.statut === "error") annoncer("incident", "Le changement n'a pas été fait. Réessayez.");
    if (retour?.statut !== "success") return;
    if (retour.action === "UPDATE_PASSWORD") annoncer("succes", "Votre mot de passe est changé.");
    if (retour.action === "CONFIGURE_TOTP") void finirRemplacement();
    // Une seule fois, au retour de la page de connexion.
  }, []);

  if (!c) return <><Titre nom="Mon compte" />{erreur ? <Erreur message={erreur} /> : <Attente />}</>;
  const telephone = c.telephones[0];
  const administrateur = c.roles.includes("administrateur");
  return (
    <>
      <Titre nom="Mon compte">
        Vos informations et vos moyens de connexion. Votre identifiant est <strong>{c.identifiant}</strong>.
      </Titre>
      <Erreur message={erreur} />
      {c.telephones.length > 1 && !enCours && (
        <div className="avis-compte" role="alert">
          <div>
            <strong>Votre changement de téléphone n'est pas fini</strong>
            <p>Pour l'instant, seuls les codes de l'ancien téléphone sont acceptés.</p>
          </div>
          <button onClick={finirRemplacement}>Garder seulement le nouveau</button>
        </div>
      )}
      <div className="fiche">
        <div className="pile">
          <Panneau titre="Vos informations">
            <Informations
              key={[c.prenom, c.nom, c.courriel].join("\n")}
              compte={c}
              apres={async () => {
                await Promise.all([charger(), relireMoi()]);
              }}
            />
          </Panneau>
          <Panneau titre="Ce que vous ne changez pas ici">
            <dl className="systeme">
              <div><dt>Identifiant</dt><dd>{c.identifiant}<small className="lignes">Il signe vos actions au journal des preuves : il ne change jamais.</small></dd></div>
              <div><dt>Rôles</dt><dd>{c.roles.join(", ") || "aucun"}<small className="lignes">{administrateur ? "Seul un autre administrateur peut les changer." : "Seul un administrateur peut les changer."}</small></dd></div>
            </dl>
          </Panneau>
        </div>
        <div className="pile">
          <Panneau titre="Connexion">
            <ul className="acces">
              <li>
                <div>
                  Mot de passe
                  <small className="lignes">{c.mot_de_passe_change_le ? `changé ${formaterDate(c.mot_de_passe_change_le)}` : "jamais changé"}</small>
                </div>
                <button className="discret" onClick={() => void keycloak.login({ action: "UPDATE_PASSWORD" })}>
                  <Icone de={KeyRound} />Changer de mot de passe
                </button>
              </li>
              <li>
                <div>
                  {telephone?.nom ? `Téléphone « ${telephone.nom} »` : "Téléphone"}
                  <small className="lignes">{telephone?.ajoute_le ? `donne vos codes depuis ${formaterDate(telephone.ajoute_le)}` : "aucun code enregistré"}</small>
                </div>
                <button className="discret" onClick={() => void keycloak.login({ action: "CONFIGURE_TOTP" })}>
                  <Icone de={Smartphone} />Changer de téléphone
                </button>
              </li>
            </ul>
            <p className="aide">
              Votre mot de passe et un code vous sont demandés avant chaque changement. Téléphone perdu : seul
              un administrateur peut réinitialiser votre accès.
            </p>
          </Panneau>
          {!administrateur && (
            <Panneau
              titre="Appareils de confiance"
              action={c.appareils.length > 0 && (
                <button className="discret" onClick={() => setOubli(true)}>
                  <Icone de={MonitorOff} />Oublier mes appareils
                </button>
              )}
            >
              <ListeAppareils appareils={c.appareils} />
            </Panneau>
          )}
          <Panneau titre="Sessions ouvertes">
            <ListeSessions sessions={c.sessions} vide="Aucune session ouverte." />
          </Panneau>
          <Panneau titre="Dernières connexions">
            <ListeConnexions connexions={c.connexions} />
            <p className="aide">Une connexion que vous ne reconnaissez pas ? Changez de mot de passe et prévenez un administrateur.</p>
          </Panneau>
        </div>
      </div>
      {oubli && <OublierAppareils fermer={() => setOubli(false)} />}
    </>
  );
}

function Informations({ compte, apres }: { compte: CompteDetail; apres: () => Promise<void> }) {
  const [enCours, setEnCours] = useState(false);
  const [erreur, setErreur] = useState<string>();
  async function envoyer(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    const saisie = valeurs(e.currentTarget);
    setEnCours(true);
    setErreur(undefined);
    try {
      const suite = await appeler<Suite>("PATCH", CHEMIN, saisie);
      if (suite.avertissement) annoncer("incident", suite.avertissement);
      annoncer("succes", "Vos informations sont enregistrées.");
      await apres();
    } catch (e) {
      setErreur((e as Error).message);
    } finally {
      setEnCours(false);
    }
  }
  return (
    <form className="formulaire" onSubmit={envoyer}>
      <div className="paire">
        <Champ nom="prenom" libelle="Prénom" defaultValue={compte.prenom} maxLength={255} pattern=".*\S.*" autoComplete="given-name" />
        <Champ nom="nom" libelle="Nom" defaultValue={compte.nom} maxLength={255} pattern=".*\S.*" autoComplete="family-name" />
      </div>
      <Champ nom="courriel" libelle="Courriel" type="email" defaultValue={compte.courriel} maxLength={255} autoComplete="email" />
      <p className="aide">
        L'ancienne et la nouvelle valeur sont inscrites au journal des comptes. Les entrées déjà écrites ne changent pas.
      </p>
      <Erreur message={erreur} />
      <button disabled={enCours}>{enCours ? "Enregistrement…" : "Enregistrer"}</button>
    </form>
  );
}

/** Chacun retire ses propres appareils, sans attendre l'administrateur : cela redemande seulement le code. */
function OublierAppareils({ fermer }: { fermer: () => void }) {
  const { boite, onClose } = useFenetre(fermer);
  async function oublier() {
    boite.current?.close();
    // La session est fermée sur le serveur : la page de connexion s'ouvre.
    if (await agir("POST", `${CHEMIN}/retrait-appareils`, "Vos appareils sont oubliés.")) await keycloak.login();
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
