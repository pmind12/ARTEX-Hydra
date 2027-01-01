package db

import (
	"errors"
	"strconv"
	"strings"
	"time"
)

// Loot is one item in the "treasure chest": a secret harvested during an
// engagement (a credential, API key, token or other secret), tied back to where
// it came from. Unlike TaskCredential it is global (cross-run) and its value is a
// free-form secret, not necessarily a login.
//
// SecretValue is encrypted at rest (secrets.go, colLoot) and masked by the HTTP
// API; agent tools read it decrypted. Anything injected into agent context
// transits to the LLM provider, so treat recorded values as sensitive.
type Loot struct {
	ID          int64     `json:"id"`
	Kind        string    `json:"kind"` // credential | api_key | token | secret | other
	Label       string    `json:"label"`
	Username    string    `json:"username,omitempty"`
	SecretValue string    `json:"secret_value"`
	Location    string    `json:"location,omitempty"` // URL / endpoint / file where it was found
	Source      string    `json:"source"`             // user | agent | auto
	Note        string    `json:"note,omitempty"`
	TaskID      *int64    `json:"task_id,omitempty"`
	FindingID   *int64    `json:"finding_id,omitempty"`
	AssetID     *int64    `json:"asset_id,omitempty"`
	CreatedAt   time.Time `json:"created_at"`
	UpdatedAt   time.Time `json:"updated_at"`
}

// LootInput validates and normalizes one upsert.
type LootInput struct {
	Kind        string
	Label       string
	Username    string
	SecretValue string
	Location    string
	Source      string
	Note        string
	TaskID      *int64
	FindingID   *int64
	AssetID     *int64
}

var ErrLootInvalid = errors.New("loot needs a kind, a label, and a value")

func validLootKind(k string) bool {
	switch k {
	case "credential", "api_key", "token", "secret", "other":
		return true
	}
	return false
}

func (in LootInput) normalize() (LootInput, error) {
	in.Kind = strings.TrimSpace(strings.ToLower(in.Kind))
	in.Label = strings.TrimSpace(in.Label)
	in.Username = strings.TrimSpace(in.Username)
	in.SecretValue = strings.TrimSpace(in.SecretValue)
	in.Location = strings.TrimSpace(in.Location)
	in.Note = strings.TrimSpace(in.Note)
	if in.Kind == "" {
		in.Kind = "secret"
	}
	if !validLootKind(in.Kind) {
		return in, errors.New("invalid loot kind (want credential|api_key|token|secret|other)")
	}
	if in.Source != "user" && in.Source != "auto" {
		in.Source = "agent"
	}
	if in.Label == "" || in.SecretValue == "" {
		return in, ErrLootInvalid
	}
	return in, nil
}

// InsertLoot records a loot item, overwriting the value/note of an existing entry
// with the same (kind, label, location, username) instead of duplicating it.
func (d *DB) InsertLoot(in LootInput) (Loot, error) {
	in, err := in.normalize()
	if err != nil {
		return Loot{}, err
	}
	sealed, err := sealSecret(colLoot, in.SecretValue)
	if err != nil {
		return Loot{}, err
	}
	fp := lootFingerprint(in.Kind + "\x00" + in.SecretValue)
	var l Loot
	err = d.QueryRow(`
		INSERT INTO loot (kind, label, username, secret_value, location, source, note, task_id, finding_id, asset_id, value_fingerprint)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
		ON CONFLICT (value_fingerprint) WHERE value_fingerprint <> '' DO UPDATE
		SET label        = CASE WHEN EXCLUDED.label = '' THEN loot.label ELSE EXCLUDED.label END,
		    username     = CASE WHEN EXCLUDED.username = '' THEN loot.username ELSE EXCLUDED.username END,
		    location     = CASE WHEN EXCLUDED.location = '' THEN loot.location ELSE EXCLUDED.location END,
		    note         = CASE WHEN EXCLUDED.note = '' THEN loot.note ELSE EXCLUDED.note END,
		    task_id      = COALESCE(loot.task_id, EXCLUDED.task_id),
		    finding_id   = COALESCE(loot.finding_id, EXCLUDED.finding_id),
		    asset_id     = COALESCE(loot.asset_id, EXCLUDED.asset_id),
		    updated_at   = now()
		RETURNING id, kind, label, username, secret_value, location, source, note, task_id, finding_id, asset_id, created_at, updated_at`,
		in.Kind, in.Label, in.Username, sealed, in.Location, in.Source, in.Note, in.TaskID, in.FindingID, in.AssetID, fp).
		Scan(&l.ID, &l.Kind, &l.Label, &l.Username, &l.SecretValue, &l.Location, &l.Source, &l.Note, &l.TaskID, &l.FindingID, &l.AssetID, &l.CreatedAt, &l.UpdatedAt)
	l.SecretValue = in.SecretValue
	return l, err
}

// LootFilter narrows a listing. Empty fields are ignored.
type LootFilter struct {
	Kind   string
	TaskID *int64
}

// ListLoot returns loot newest first, decrypting each value. Apply a LootFilter
// to scope by kind or task.
func (d *DB) ListLoot(f LootFilter) ([]Loot, error) {
	q := `SELECT id, kind, label, username, secret_value, location, source, note, task_id, finding_id, asset_id, created_at, updated_at FROM loot`
	var where []string
	var args []any
	if f.Kind != "" {
		args = append(args, f.Kind)
		where = append(where, "kind = $"+strconv.Itoa(len(args)))
	}
	if f.TaskID != nil {
		args = append(args, *f.TaskID)
		where = append(where, "task_id = $"+strconv.Itoa(len(args)))
	}
	if len(where) > 0 {
		q += " WHERE " + strings.Join(where, " AND ")
	}
	q += " ORDER BY created_at DESC, id DESC"
	rows, err := d.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Loot
	for rows.Next() {
		var l Loot
		if err := rows.Scan(&l.ID, &l.Kind, &l.Label, &l.Username, &l.SecretValue, &l.Location, &l.Source, &l.Note, &l.TaskID, &l.FindingID, &l.AssetID, &l.CreatedAt, &l.UpdatedAt); err != nil {
			return nil, err
		}
		if l.SecretValue, err = openSecret(colLoot, l.SecretValue); err != nil {
			return nil, err
		}
		out = append(out, l)
	}
	return out, rows.Err()
}

// GetLoot fetches one loot item by id, with its value decrypted. Used by the
// reveal endpoint.
func (d *DB) GetLoot(id int64) (Loot, error) {
	var l Loot
	err := d.QueryRow(`
		SELECT id, kind, label, username, secret_value, location, source, note, task_id, finding_id, asset_id, created_at, updated_at
		FROM loot WHERE id = $1`, id).
		Scan(&l.ID, &l.Kind, &l.Label, &l.Username, &l.SecretValue, &l.Location, &l.Source, &l.Note, &l.TaskID, &l.FindingID, &l.AssetID, &l.CreatedAt, &l.UpdatedAt)
	if err != nil {
		return Loot{}, err
	}
	if l.SecretValue, err = openSecret(colLoot, l.SecretValue); err != nil {
		return Loot{}, err
	}
	return l, nil
}

// DeleteLoot removes one loot item by id.
func (d *DB) DeleteLoot(id int64) error {
	tag, err := d.Exec(`DELETE FROM loot WHERE id = $1`, id)
	if err != nil {
		return err
	}
	if n, _ := tag.RowsAffected(); n == 0 {
		return errors.New("loot not found")
	}
	return nil
}

// Thin ExplorationStore wrappers so the agent-side save_loot tool needs no extra
// wiring (mirrors the task-credential wrappers).

func (s *ExplorationStore) InsertLoot(in LootInput) (Loot, error) { return s.db.InsertLoot(in) }

func (s *ExplorationStore) ListLoot(f LootFilter) ([]Loot, error) { return s.db.ListLoot(f) }
