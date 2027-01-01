-- Dedupe loot by the value itself rather than by (kind,label,location,username):
-- the same secret harvested twice (or re-found by the backfill) collapses to one
-- row, while two different secrets never collide. value_fingerprint is a keyed,
-- non-reversible fingerprint of the value (db/secrets.go lootFingerprint); the
-- value stays encrypted at rest. Empty fingerprints are excluded from the unique
-- index so legacy/blank rows never clash.
ALTER TABLE loot ADD COLUMN IF NOT EXISTS value_fingerprint TEXT NOT NULL DEFAULT '';
ALTER TABLE loot DROP CONSTRAINT IF EXISTS loot_kind_label_location_username_key;
CREATE UNIQUE INDEX IF NOT EXISTS uq_loot_fingerprint ON loot(value_fingerprint) WHERE value_fingerprint <> '';
