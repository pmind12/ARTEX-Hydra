-- Loot store ("treasure chest"): a global, cross-run collection of secrets
-- harvested during engagements — credentials, API keys, tokens and other secrets
-- — each tied back to where it came from (finding / asset / task + location).
-- The secret value is encrypted at rest (secrets.go colLoot) and masked by the
-- HTTP API; agent tools read it decrypted. task_id uses ON DELETE SET NULL so
-- retiring a task never destroys the loot it produced.
CREATE TABLE IF NOT EXISTS loot (
    id           BIGSERIAL PRIMARY KEY,
    kind         TEXT NOT NULL DEFAULT 'secret' CHECK (kind IN ('credential','api_key','token','secret','other')),
    label        TEXT NOT NULL DEFAULT '',
    username     TEXT NOT NULL DEFAULT '',
    secret_value TEXT NOT NULL DEFAULT '',
    location     TEXT NOT NULL DEFAULT '',
    source       TEXT NOT NULL DEFAULT 'agent' CHECK (source IN ('user','agent','auto')),
    note         TEXT NOT NULL DEFAULT '',
    task_id      BIGINT REFERENCES tasks(id) ON DELETE SET NULL,
    finding_id   BIGINT,
    asset_id     BIGINT,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (kind, label, location, username)
);
CREATE INDEX IF NOT EXISTS idx_loot_kind ON loot(kind);
CREATE INDEX IF NOT EXISTS idx_loot_task ON loot(task_id);
CREATE INDEX IF NOT EXISTS idx_loot_created ON loot(created_at DESC);
