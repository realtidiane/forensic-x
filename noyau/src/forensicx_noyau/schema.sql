CREATE SCHEMA IF NOT EXISTS noyau;

CREATE TABLE IF NOT EXISTS noyau.analyse (
    id uuid PRIMARY KEY,
    affaire_id uuid NOT NULL,
    preuve_id uuid NOT NULL,
    copie_id uuid NOT NULL,
    outil text NOT NULL,
    fichier text NOT NULL,
    sha256 text NOT NULL,
    motif text NOT NULL,
    demandee_le timestamptz NOT NULL DEFAULT now(),
    etat text NOT NULL DEFAULT 'en_attente'
        CHECK (etat IN ('en_attente', 'en_cours', 'terminee', 'partielle', 'echouee')),
    message text NOT NULL DEFAULT '',
    finie_le timestamptz,
    version text NOT NULL DEFAULT '',
    sha256_manifeste text,
    -- Reste vide tant que le registre n'a pas inscrit la fin au journal.
    fin_inscrite_le timestamptz
);
CREATE INDEX IF NOT EXISTS analyse_affaire ON noyau.analyse (affaire_id, demandee_le);
CREATE UNIQUE INDEX IF NOT EXISTS analyse_unique_en_cours ON noyau.analyse (copie_id, outil)
    WHERE finie_le IS NULL;

CREATE TABLE IF NOT EXISTS noyau.constat (
    analyse_id uuid NOT NULL REFERENCES noyau.analyse,
    numero integer NOT NULL,
    type text NOT NULL,
    date timestamptz,
    type_date text,
    sources jsonb NOT NULL,
    donnees jsonb NOT NULL,
    PRIMARY KEY (analyse_id, numero)
);
CREATE INDEX IF NOT EXISTS constat_date ON noyau.constat (analyse_id, date, numero)
    WHERE date IS NOT NULL;

-- Une demande que son moteur ne prend pas repasse après les autres.
ALTER TABLE noyau.analyse ADD COLUMN IF NOT EXISTS reportee_le timestamptz;

-- Ce que le moteur doit chercher dans la copie, si ce n'est pas toute la copie.
ALTER TABLE noyau.analyse ADD COLUMN IF NOT EXISTS precisions jsonb;

-- La demande d'annulation est au journal ; l'analyse finit quand son moteur s'est arrêté.
ALTER TABLE noyau.analyse ADD COLUMN IF NOT EXISTS annulee_le timestamptz;
ALTER TABLE noyau.analyse DROP CONSTRAINT IF EXISTS analyse_etat_check;
ALTER TABLE noyau.analyse ADD CONSTRAINT analyse_etat_check
    CHECK (etat IN ('en_attente', 'en_cours', 'terminee', 'partielle', 'echouee', 'annulee'));

-- Nombre de constats par type : les compter à chaque affichage serait trop long.
ALTER TABLE noyau.analyse ADD COLUMN IF NOT EXISTS constats jsonb;
UPDATE noyau.analyse a SET constats = (
    SELECT jsonb_object_agg(type, n)
    FROM (SELECT type, count(*) AS n FROM noyau.constat WHERE analyse_id = a.id GROUP BY type) t
) WHERE constats IS NULL AND etat IN ('terminee', 'partielle');

-- Nombre d'alertes par gravité, compté une fois pour le tableau de bord.
ALTER TABLE noyau.analyse ADD COLUMN IF NOT EXISTS gravites jsonb;
UPDATE noyau.analyse a SET gravites = (
    SELECT jsonb_object_agg(gravite, n) FROM (
        SELECT donnees->>'gravite' AS gravite, count(*) AS n FROM noyau.constat
        WHERE analyse_id = a.id AND type = 'alerte' AND donnees->>'gravite' IS NOT NULL GROUP BY 1
    ) t
) WHERE gravites IS NULL AND constats ? 'alerte';

-- Ce qui peut se retrouver dans une autre preuve, relevé dans les constats de chaque analyse.
-- Tout se recalcule à partir des constats : `elements_version` dit avec quelle lecture.
ALTER TABLE noyau.analyse ADD COLUMN IF NOT EXISTS elements_version integer NOT NULL DEFAULT 0;
CREATE TABLE IF NOT EXISTS noyau.element (
    analyse_id uuid NOT NULL REFERENCES noyau.analyse,
    genre text NOT NULL,
    valeur text NOT NULL,
    nombre integer NOT NULL,
    premiere timestamptz,
    derniere timestamptz,
    appuis text[] NOT NULL,
    -- Les premiers constats, ceux qui portent un point d'appui d'abord.
    numeros integer[] NOT NULL,
    PRIMARY KEY (analyse_id, genre, valeur)
);

-- Les rapports validés, tels quels. Leur empreinte est au journal du registre.
CREATE TABLE IF NOT EXISTS noyau.rapport (
    id uuid PRIMARY KEY,
    affaire_id uuid NOT NULL,
    numero integer NOT NULL,
    valide_le timestamptz NOT NULL,
    sha256 text NOT NULL,
    contenu bytea NOT NULL,
    UNIQUE (affaire_id, numero)
);

-- Ce qui est parti vers une IA extérieure, tel quel, et ce qui en est revenu. Le journal du registre en porte
-- l'empreinte. Coût en millionièmes de dollar, au plus haut tant que la réponse n'est pas connue.
CREATE TABLE IF NOT EXISTS noyau.envoi_ia (
    id uuid PRIMARY KEY,
    affaire_id uuid NOT NULL,
    envoye_le timestamptz NOT NULL DEFAULT now(),
    modele text NOT NULL,
    demande bytea NOT NULL,
    sha256 text NOT NULL,
    reponse bytea NOT NULL DEFAULT '',
    message text NOT NULL DEFAULT '',
    cout bigint NOT NULL
);
CREATE INDEX IF NOT EXISTS envoi_ia_date ON noyau.envoi_ia (envoye_le);
