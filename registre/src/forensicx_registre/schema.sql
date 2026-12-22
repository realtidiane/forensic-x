CREATE SCHEMA registre;

CREATE TABLE registre.affaire (
    id uuid PRIMARY KEY,
    reference text NOT NULL UNIQUE CHECK (reference <> ''),
    intitule text NOT NULL,
    responsable text NOT NULL,
    statut text NOT NULL DEFAULT 'ouverte' CHECK (statut IN ('ouverte', 'cloturee')),
    creee_le timestamptz NOT NULL
);

-- Personnes déjà connectées. Le compte lui-même est géré par Keycloak.
CREATE TABLE registre.utilisateur (
    sujet text PRIMARY KEY CHECK (sujet <> ''),
    identifiant text NOT NULL,
    nom text NOT NULL
);

CREATE TABLE registre.affaire_membre (
    affaire_id uuid NOT NULL REFERENCES registre.affaire,
    sujet text NOT NULL REFERENCES registre.utilisateur,
    ajoute_le timestamptz NOT NULL,
    PRIMARY KEY (affaire_id, sujet)
);

CREATE TABLE registre.preuve (
    id uuid PRIMARY KEY,
    affaire_id uuid NOT NULL REFERENCES registre.affaire,
    nom text NOT NULL,
    nature text NOT NULL,
    sha256 text NOT NULL CHECK (sha256 ~ '^[0-9a-f]{64}$'),
    taille bigint NOT NULL CHECK (taille > 0),
    remettant text NOT NULL,
    lieu text NOT NULL,
    recue_le timestamptz NOT NULL,
    methode text NOT NULL,
    motif text NOT NULL,
    autorisation text NOT NULL,
    conserver_jusqu_au date NOT NULL,
    emplacement text NOT NULL UNIQUE,
    deposee_le timestamptz NOT NULL,
    UNIQUE (affaire_id, sha256)
);

CREATE TABLE registre.copie_travail (
    id uuid PRIMARY KEY,
    preuve_id uuid NOT NULL REFERENCES registre.preuve,
    sha256 text NOT NULL,
    emplacement text NOT NULL,
    creee_le timestamptz NOT NULL,
    detruite_le timestamptz
);

-- Sans clé étrangère : le journal doit rester lisible et vérifiable seul.
CREATE TABLE registre.entree_journal (
    sequence bigint PRIMARY KEY CHECK (sequence > 0),
    affaire_id uuid,
    preuve_id uuid,
    acteur text NOT NULL CHECK (acteur <> ''),
    action text NOT NULL,
    motif text NOT NULL,
    date_utc timestamptz NOT NULL,
    details jsonb NOT NULL,
    empreinte_precedente text NOT NULL,
    empreinte text NOT NULL UNIQUE
);

CREATE TABLE registre.scelle_journal (
    id uuid PRIMARY KEY,
    sequence bigint NOT NULL,
    empreinte text NOT NULL,
    signature text NOT NULL,
    lieu_export text NOT NULL,
    cree_le timestamptz NOT NULL
);

CREATE FUNCTION registre.refuser_modification() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'La table % accepte seulement l''ajout', TG_TABLE_NAME;
END $$;

CREATE TRIGGER ajout_seul BEFORE UPDATE OR DELETE OR TRUNCATE ON registre.entree_journal
    FOR EACH STATEMENT EXECUTE FUNCTION registre.refuser_modification();
CREATE TRIGGER ajout_seul BEFORE UPDATE OR DELETE OR TRUNCATE ON registre.preuve
    FOR EACH STATEMENT EXECUTE FUNCTION registre.refuser_modification();
CREATE TRIGGER ajout_seul BEFORE UPDATE OR DELETE OR TRUNCATE ON registre.scelle_journal
    FOR EACH STATEMENT EXECUTE FUNCTION registre.refuser_modification();

DO $$
BEGIN
    IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'registre_application') THEN
        CREATE ROLE registre_application NOLOGIN;
    END IF;
END $$;

GRANT USAGE ON SCHEMA registre TO registre_application;
GRANT SELECT, INSERT ON ALL TABLES IN SCHEMA registre TO registre_application;
GRANT UPDATE (statut) ON registre.affaire TO registre_application;
GRANT UPDATE (detruite_le) ON registre.copie_travail TO registre_application;
GRANT UPDATE (identifiant, nom) ON registre.utilisateur TO registre_application;
GRANT DELETE ON registre.affaire_membre TO registre_application;
