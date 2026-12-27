import {
  ArrowLeft, Ban, Check, CircleAlert, KeyRound, LockOpen, LogOut, MonitorOff, RotateCcw, UserPlus,
} from "lucide-react";
import { type FormEvent, useEffect, useState } from "react";
import { annoncer, Panneau, Champ, Depuis, Erreur, Icone, Pastille, useTri, valeurs } from "../composants";
import { formaterDate } from "../format";
import { appeler } from "../service";
import { JournalDesComptes } from "./Journal";
import { accorder, MotDePasse, useActions, useLecture } from "./outils";
import { type Compte, type CompteDetail, type CompteListe, type NomRole, ROLES, type Session, type Suite } from "./types";

const simplifier = (t: string) => t.normalize("NFD").replace(/\p{M}/gu, "").toLowerCase();
const nommer = (c: Compte) => `${c.prenom} ${c.nom}`.trim() || c.identifiant;

const EtatCompte = ({ actif }: { actif: boolean }) =>
  actif ? <Pastille ton="succes" icone={Check}>Actif</Pastille> : <Pastille ton="calme" icone={Ban}>Désactivé</Pastille>;

export function Comptes() {
  const { donnees: comptes, erreur } = useLecture<CompteListe[]>("/administration/comptes", 60_000);
  const [texte, setTexte] = useState("");
  const [role, setRole] = useState("");
  const [etat, setEtat] = useState("");
  const vus = comptes?.filter(
    (c) =>
      simplifier(`${nommer(c)} ${c.identifiant} ${c.courriel}`).includes(simplifier(texte.trim())) &&
      (!role || (role === "aucun" ? c.roles.length === 0 : c.roles.includes(role as NomRole))) &&
      (!etat || c.actif === (etat === "actif")),
  );
  const { triees, colonne, place } = useTri(vus?.map((c) => ({ ...c, id: c.sujet })) ?? [], {
    personne: nommer,
    etat: (c) => (c.actif ? 0 : 1),
    roles: (c) => c.roles.join(),
    affaires: (c) => c.affaires ?? 0,
    connexion: (c) => (c.derniere_connexion ? Date.parse(c.derniere_connexion) : 0),
  });
  return (
    <>
      <div className="titre">
        <h1>Comptes</h1>
        <a className="action" href="#nouveau-compte">
          <Icone de={UserPlus} />
          Créer un compte
        </a>
      </div>
      <Erreur message={erreur} />
      <div className="filtres">
        <input type="search" aria-label="Chercher un compte" placeholder="Nom, identifiant ou courriel" value={texte} onChange={(e) => setTexte(e.target.value)} />
        <select aria-label="Rôle" value={role} onChange={(e) => setRole(e.target.value)}>
          <option value="">Tous les rôles</option>
          {Object.keys(ROLES).map((r) => <option key={r}>{r}</option>)}
          <option value="aucun">sans rôle</option>
        </select>
        <select aria-label="État" value={etat} onChange={(e) => setEtat(e.target.value)}>
          <option value="">Tous les états</option>
          <option value="actif">Actifs</option>
          <option value="inactif">Désactivés</option>
        </select>
        {vus && <small>{accorder(vus.length, "compte")}</small>}
      </div>
      {vus && (
        <div className="defilement" tabIndex={0} role="region" aria-label="Liste des comptes">
          <table>
            <thead>
              <tr>
                {colonne("personne", "Personne")}
                {colonne("etat", "État")}
                {colonne("roles", "Rôles")}
                {colonne("affaires", "Affaires ouvertes", true)}
                {colonne("connexion", "Dernière connexion")}
              </tr>
            </thead>
            <tbody>
              {triees.map((c) => (
                <tr key={c.sujet} className={c.actif ? "vers" : "vers inactif"} style={place(c.id)}>
                  <td className="texte">
                    <a className="nom" href={`#comptes/${c.sujet}`}>{nommer(c)}</a>
                    <small>{c.identifiant}, {c.courriel}</small>
                  </td>
                  <td><EtatCompte actif={c.actif} /></td>
                  <td>{c.roles.join(", ") || <span className="gravite">aucun</span>}</td>
                  <td className="nombre">{c.roles.includes("administrateur") ? "sans objet" : (c.affaires ?? "?")}</td>
                  <td>{c.derniere_connexion ? formaterDate(c.derniere_connexion) : "Aucune récente"}</td>
                </tr>
              ))}
            </tbody>
          </table>
          {vus.length === 0 && <p className="vide lecture">Aucun compte ne correspond.</p>}
        </div>
      )}
    </>
  );
}

/** Administrateur ne se cumule pas : le cocher décoche le reste, et inversement. */
function ChoixRoles({ roles, changer }: { roles: NomRole[]; changer: (r: NomRole[]) => void }) {
  const [retires, setRetires] = useState<NomRole[]>([]);
  function basculer(role: NomRole, coche: boolean) {
    const exclus = !coche ? [] : roles.filter((x) => (role === "administrateur") !== (x === "administrateur"));
    setRetires(exclus);
    changer(coche ? [...roles.filter((x) => !exclus.includes(x)), role] : roles.filter((x) => x !== role));
  }
  return (
    <fieldset className="choix-roles">
      <legend>Rôles</legend>
      {(Object.keys(ROLES) as NomRole[]).map((r) => (
        <label key={r}>
          <input
            type="checkbox"
            checked={roles.includes(r)}
            onChange={(e) => basculer(r, e.target.checked)}
          />
          <span>
            {r}
            <small>{ROLES[r]}{r === "administrateur" && ". Ne se cumule avec aucun autre rôle."}</small>
          </span>
        </label>
      ))}
      <p className="aide" role="status">
        {retires.length > 0 &&
          `${retires.length > 1 ? "Rôles décochés" : "Rôle décoché"} : ${retires.join(", ")}. Le rôle administrateur ne se cumule avec aucun autre.`}
      </p>
    </fieldset>
  );
}

function Formulaire(props: {
  compte?: CompteDetail;
  envoyer: (corps: Record<string, unknown>) => Promise<void>;
}) {
  const { compte } = props;
  const [roles, setRoles] = useState<NomRole[]>(compte?.roles ?? []);
  const [erreur, setErreur] = useState<string>();
  const [enCours, setEnCours] = useState(false);
  async function envoyer(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    if (roles.length === 0) return setErreur("Choisissez au moins un rôle. Pour fermer un accès, désactivez le compte.");
    const saisie = valeurs(e.currentTarget);
    setEnCours(true);
    setErreur(undefined);
    try {
      await props.envoyer({ ...saisie, roles });
    } catch (e) {
      setErreur((e as Error).message);
    } finally {
      setEnCours(false);
    }
  }
  return (
    <form className="formulaire" onSubmit={envoyer}>
      {!compte && (
        <Champ
          nom="identifiant" libelle="Identifiant" autoComplete="off" pattern="[A-Za-z0-9][A-Za-z0-9._\-]{1,62}"
          aide="Lettres sans accent, chiffres, point ou tiret. Il figure au journal et ne change plus."
        />
      )}
      <div className="paire">
        <Champ nom="prenom" libelle="Prénom" defaultValue={compte?.prenom} maxLength={255} autoComplete="off" />
        <Champ nom="nom" libelle="Nom" defaultValue={compte?.nom} maxLength={255} autoComplete="off" />
      </div>
      <Champ nom="courriel" libelle="Courriel" type="email" defaultValue={compte?.courriel} autoComplete="off" />
      <ChoixRoles roles={roles} changer={setRoles} />
      {roles.includes("auditeur") && !compte?.roles.includes("auditeur") && (
        <p className="aide">
          Un auditeur lit toutes les affaires. Les responsables et les auditeurs en seront avertis.
        </p>
      )}
      {compte && [...roles].sort().join() !== [...compte.roles].sort().join() && (
        <p className="aide">Changer les rôles déconnecte la personne, qui pourra se reconnecter aussitôt.</p>
      )}
      <Champ nom="motif" libelle="Motif" pattern=".*\S.*" maxLength={2000} aide="Inscrit au journal, avec votre nom." />
      <Erreur message={erreur} />
      <button disabled={enCours}>{compte ? "Enregistrer les changements" : "Créer le compte"}</button>
    </form>
  );
}

export function NouveauCompte() {
  const [cree, setCree] = useState<{ identifiant: string; valeur: string }>();
  return (
    <>
      <h1>Créer un compte</h1>
      <Formulaire
        envoyer={async (corps) => {
          const suite = await appeler<Suite>("POST", "/administration/comptes", corps);
          if (suite.avertissement) annoncer("incident", suite.avertissement);
          setCree({ identifiant: String(corps.identifiant).toLowerCase(), valeur: suite.mot_de_passe ?? "" });
        }}
      />
      {cree && <MotDePasse {...cree} fermer={() => (window.location.hash = "comptes")} />}
    </>
  );
}

export function FicheCompte({ sujet, moi, annoncerNom }: {
  sujet: string;
  moi: string;
  annoncerNom: (personne: { sujet: string; nom: string }) => void;
}) {
  const { donnees: c, erreur, charger } = useLecture<CompteDetail>(`/administration/comptes/${sujet}`);
  const nom = c && nommer(c);
  useEffect(() => {
    if (nom) annoncerNom({ sujet, nom });
  }, [sujet, nom, annoncerNom]);
  const [version, setVersion] = useState(0);
  const relire = async () => {
    await charger();
    setVersion((v) => v + 1);
  };
  const [dialogues, demander] = useActions(relire);
  const retour = (
    <p><a href="#comptes"><Icone de={ArrowLeft} /> Tous les comptes</a></p>
  );
  if (!c) return <>{retour}<Erreur message={erreur} /></>;
  const soi = sujet === moi;
  return (
    <>
      {retour}
      {dialogues}
      <div className="titre">
        <div>
          <h1>{nommer(c)}</h1>
          <p className="etat-compte">{c.identifiant} <EtatCompte actif={c.actif} /></p>
        </div>
        {!soi && (
          <div className="boutons">
            {c.bloque && (
              <button onClick={() => demander("deverrouillage", c)}><Icone de={LockOpen} />Débloquer</button>
            )}
            <button className="discret" onClick={() => demander("reinitialisation", c)}>
              <Icone de={KeyRound} />Réinitialiser l'accès
            </button>
            {c.actif ? (
              <button className="discret" onClick={() => demander("desactivation", c)}><Icone de={Ban} />Désactiver</button>
            ) : (
              <button onClick={() => demander("reactivation", c)}><Icone de={RotateCcw} />Réactiver</button>
            )}
          </div>
        )}
      </div>
      <Erreur message={erreur} />
      {c.bloque && <p className="erreur">Compte bloqué quelques minutes après {accorder(c.echecs, "erreur")} de suite.</p>}
      <div className="fiche">
        <Panneau titre={soi ? "Votre compte" : "Identité et rôles"}>
          {soi ? (
            <p>
              Vous ne modifiez pas votre propre compte : demandez à un autre administrateur, ou utilisez
              gerer.py sur le serveur. Personne ne peut ainsi s'ajouter un droit.
            </p>
          ) : (
            <Formulaire
              key={[c.prenom, c.nom, c.courriel, ...c.roles].join("\n")}
              compte={c}
              envoyer={async (corps) => {
                const suite = await appeler<Suite>("PATCH", `/administration/comptes/${sujet}`, corps);
                if (suite.avertissement) annoncer("incident", suite.avertissement);
                annoncer("succes", `${c.identifiant} est modifié.`);
                await relire();
              }}
            />
          )}
        </Panneau>
        <div className="pile">
          <Panneau titre="Accès">
            <dl className="systeme">
              <div><dt>Rôles</dt><dd>{c.roles.join(", ") || "aucun"}</dd></div>
              <div>
                <dt>Code sur téléphone</dt>
                <dd>
                  {c.code_enregistre
                    ? <Pastille ton="succes" icone={Check}>Enregistré</Pastille>
                    : <Pastille ton="attention" icone={CircleAlert}>À la prochaine connexion</Pastille>}
                </dd>
              </div>
              <div><dt>Mot de passe changé</dt><dd>{c.mot_de_passe_change_le ? formaterDate(c.mot_de_passe_change_le) : "Jamais"}</dd></div>
              <div><dt>Compte créé</dt><dd>{c.cree_le ? formaterDate(c.cree_le) : "Date inconnue"}</dd></div>
            </dl>
          </Panneau>
          <Panneau
            titre="Sessions ouvertes"
            action={!soi && c.sessions.length > 0 && (
              <button className="discret" onClick={() => demander("fermeture-sessions", c)}>
                <Icone de={LogOut} />Fermer
              </button>
            )}
          >
            {c.sessions.length === 0 ? <p className="aide">Cette personne n'est pas connectée.</p> : (
              <ul className="passages">
                {c.sessions.map((s) => (
                  <li key={s.id}>
                    Depuis {s.adresse}
                    <small className="lignes">ouverte {formaterDate(s.debut)}, active il y a <Depuis instant={s.derniere_activite} /></small>
                  </li>
                ))}
              </ul>
            )}
          </Panneau>
          <Panneau
            titre="Appareils de confiance"
            action={!soi && c.appareils.length > 0 && (
              <button className="discret" onClick={() => demander("retrait-appareils", c)}>
                <Icone de={MonitorOff} />Retirer
              </button>
            )}
          >
            {c.appareils.length === 0 ? <p className="aide">Aucun : le code est demandé à chaque connexion.</p> : (
              <ul className="passages">
                {c.appareils.map((x) => (
                  <li key={x.id}>
                    {x.nom}
                    <small className="lignes">ajouté {formaterDate(x.ajoute_le)}, sans code jusqu'au {formaterDate(x.expire_le)}</small>
                  </li>
                ))}
              </ul>
            )}
          </Panneau>
          <Panneau titre="Dernières connexions">
            {c.connexions.length === 0 ? <p className="aide">Aucune connexion enregistrée.</p> : (
              <ul className="passages">
                {c.connexions.slice(0, 8).map((x) => (
                  <li key={x.date_utc}>
                    <Pastille ton={x.reussie ? "succes" : "incident"} icone={x.reussie ? Check : CircleAlert}>
                      {x.reussie ? "Réussie" : "Refusée"}
                    </Pastille>
                    <small>{formaterDate(x.date_utc)}, depuis {x.adresse}</small>
                  </li>
                ))}
              </ul>
            )}
          </Panneau>
          <Panneau titre="Ce qui a été fait à ce compte">
            <JournalDesComptes identifiant={c.identifiant} version={version} />
          </Panneau>
        </div>
      </div>
    </>
  );
}

export function Sessions({ moi }: { moi: string }) {
  const { donnees: sessions, erreur, charger } = useLecture<Session[]>("/administration/sessions", 30_000);
  const [dialogues, demander] = useActions(charger);
  return (
    <>
      {dialogues}
      <h1>Sessions ouvertes</h1>
      <p className="lecture">
        Une session se ferme seule après 30 minutes sans activité, et après 8 heures dans tous les cas.
      </p>
      <Erreur message={erreur} />
      {sessions && (
        <div className="defilement" tabIndex={0} role="region" aria-label="Sessions ouvertes">
          <table>
            <thead>
              <tr>
                <th scope="col">Compte</th><th scope="col">Adresse</th><th scope="col">Ouverte</th>
                <th scope="col">Dernière activité</th><th scope="col">Action</th>
              </tr>
            </thead>
            <tbody>
              {sessions.map((s) => (
                <tr key={s.id}>
                  <td><a href={`#comptes/${s.sujet}`}>{s.identifiant}</a></td>
                  <td>{s.adresse}</td>
                  <td>{formaterDate(s.debut)}</td>
                  <td>il y a <Depuis instant={s.derniere_activite} /></td>
                  <td>
                    {s.sujet === moi ? "Votre session" : (
                      <button className="discret" onClick={() => demander("fermeture-sessions", s)}>
                        <Icone de={LogOut} />Fermer ses sessions
                      </button>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </>
  );
}
