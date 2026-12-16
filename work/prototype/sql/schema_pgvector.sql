-- DDL целевого контура: PostgreSQL + pgvector (чеклист Ады, блок 10 / п. 2.5)
-- Демо-прототип ВКР хранит данные в JSON; этот скрипт — заготовка промышленного контура.

CREATE EXTENSION IF NOT EXISTS vector;

CREATE TABLE IF NOT EXISTS threat (
    id            VARCHAR(64) PRIMARY KEY,
    name          TEXT NOT NULL,
    description   TEXT,
    raw_text      TEXT,
    category      VARCHAR(128),
    embedding     vector(768)
);

CREATE TABLE IF NOT EXISTS vulnerability (
    id                  VARCHAR(64) PRIMARY KEY,
    name                TEXT NOT NULL,
    description         TEXT,
    raw_text            TEXT,
    cvss_score          NUMERIC(4, 1),
    affected_software   TEXT,
    embedding           vector(768)
);

CREATE TABLE IF NOT EXISTS tactic (
    id          VARCHAR(64) PRIMARY KEY,
    name        TEXT NOT NULL,
    description TEXT,
    embedding   vector(768)
);

CREATE TABLE IF NOT EXISTS technique (
    id          VARCHAR(64) PRIMARY KEY,
    tactic_id   VARCHAR(64) REFERENCES tactic(id),
    name        TEXT NOT NULL,
    description TEXT,
    embedding   vector(768)
);

CREATE TABLE IF NOT EXISTS violator (
    id          VARCHAR(64) PRIMARY KEY,
    type        VARCHAR(128),
    description TEXT
);

CREATE TABLE IF NOT EXISTS impact_object (
    id          VARCHAR(64) PRIMARY KEY,
    name        TEXT NOT NULL,
    type        VARCHAR(128),
    criticality VARCHAR(64)
);

CREATE TABLE IF NOT EXISTS mapping (
    id            BIGSERIAL PRIMARY KEY,
    vuln_id       VARCHAR(64) REFERENCES vulnerability(id),
    threat_id     VARCHAR(64) REFERENCES threat(id),
    technique_id  VARCHAR(64) REFERENCES technique(id),
    similarity    NUMERIC(8, 6),
    status        VARCHAR(32) DEFAULT 'pending', -- pending|confirmed|rejected
    created_at    TIMESTAMPTZ DEFAULT now()
);

CREATE TABLE IF NOT EXISTS scenario (
    id           BIGSERIAL PRIMARY KEY,
    violator_id  VARCHAR(64) REFERENCES violator(id),
    object_id    VARCHAR(64) REFERENCES impact_object(id),
    threat_id    VARCHAR(64) REFERENCES threat(id),
    description  TEXT
);

CREATE TABLE IF NOT EXISTS app_user (
    id            BIGSERIAL PRIMARY KEY,
    login         VARCHAR(128) UNIQUE NOT NULL,
    role          VARCHAR(64) NOT NULL,
    password_hash TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS audit_log (
    id          BIGSERIAL PRIMARY KEY,
    user_id     BIGINT REFERENCES app_user(id),
    action      VARCHAR(128),
    entity_type VARCHAR(64),
    entity_id   VARCHAR(64),
    timestamp   TIMESTAMPTZ DEFAULT now()
);

-- HNSW для быстрого top-k по эмбеддингам
CREATE INDEX IF NOT EXISTS threat_embedding_hnsw
    ON threat USING hnsw (embedding vector_cosine_ops);
CREATE INDEX IF NOT EXISTS vulnerability_embedding_hnsw
    ON vulnerability USING hnsw (embedding vector_cosine_ops);
CREATE INDEX IF NOT EXISTS mapping_status_idx ON mapping(status);
