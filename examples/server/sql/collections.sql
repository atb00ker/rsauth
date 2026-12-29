CREATE SCHEMA IF NOT EXISTS example;

CREATE TABLE IF NOT EXISTS example.collections (
    id uuid PRIMARY KEY,
    sharing_position bigint NOT NULL
);

CREATE TABLE IF NOT EXISTS example.collection_records (
    collection_id uuid NOT NULL REFERENCES example.collections (id) ON DELETE CASCADE,
    id text NOT NULL,
    kid text NOT NULL,
    sealed text NOT NULL,
    PRIMARY KEY (collection_id, id)
);
