package server

import (
	"encoding/json"
	"net/http"
	"strconv"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/notify"
)

// Loot ("treasure chest") HTTP handlers: a global, cross-run view of secrets
// harvested during engagements. The agent write path is the save_loot tool;
// these routes serve the UI. Values are masked by default and revealed one at a
// time through the explicit /reveal route.

func lootDTO(l db.Loot, reveal bool) map[string]any {
	val := l.SecretValue
	if !reveal && val != "" {
		val = notify.MaskedPrefix
	}
	return map[string]any{
		"id": l.ID, "kind": l.Kind, "label": l.Label, "username": l.Username,
		"value": val, "location": l.Location, "source": l.Source, "note": l.Note,
		"task_id": l.TaskID, "finding_id": l.FindingID, "asset_id": l.AssetID,
		"created_at": l.CreatedAt, "updated_at": l.UpdatedAt,
	}
}

func (s *Server) listLoot(w http.ResponseWriter, r *http.Request) {
	f := db.LootFilter{Kind: r.URL.Query().Get("kind")}
	if t := r.URL.Query().Get("task_id"); t != "" {
		id, err := strconv.ParseInt(t, 10, 64)
		if err != nil {
			writeErr(w, 400, "invalid task_id")
			return
		}
		f.TaskID = &id
	}
	list, err := s.m.PG().ListLoot(f)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	out := make([]map[string]any, 0, len(list))
	for _, l := range list {
		out = append(out, lootDTO(l, false))
	}
	writeJSON(w, 200, map[string]any{"loot": out, "total": len(out)})
}

type lootReq struct {
	Kind      string `json:"kind"`
	Label     string `json:"label"`
	Value     string `json:"value"`
	Username  string `json:"username"`
	Location  string `json:"location"`
	Note      string `json:"note"`
	TaskID    *int64 `json:"task_id"`
	FindingID *int64 `json:"finding_id"`
}

func (s *Server) addLoot(w http.ResponseWriter, r *http.Request) {
	var req lootReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, "bad json: "+err.Error())
		return
	}
	if notify.IsMasked(req.Value) {
		writeErr(w, 400, "value is a masked placeholder; enter the real secret")
		return
	}
	l, err := s.m.PG().InsertLoot(db.LootInput{
		Kind: req.Kind, Label: req.Label, SecretValue: req.Value, Username: req.Username,
		Location: req.Location, Source: "user", Note: req.Note,
		TaskID: req.TaskID, FindingID: req.FindingID,
	})
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	writeJSON(w, 201, lootDTO(l, false))
}

func (s *Server) revealLoot(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeErr(w, 400, "invalid loot id")
		return
	}
	l, err := s.m.PG().GetLoot(id)
	if err != nil {
		writeErr(w, 404, "loot not found")
		return
	}
	writeJSON(w, 200, map[string]any{"id": l.ID, "value": l.SecretValue})
}

func (s *Server) deleteLoot(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeErr(w, 400, "invalid loot id")
		return
	}
	if err := s.m.PG().DeleteLoot(id); err != nil {
		writeErr(w, 404, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}
