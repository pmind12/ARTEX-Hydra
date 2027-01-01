package server

import (
	"context"
	"fmt"
	"net/http"
	"strings"

	"github.com/Autumn-27/artex/db"
)

// Loot backfill: a one-time, re-runnable pass that scans the findings and
// captured traffic Hydra ALREADY has, extracts secret-shaped strings, and files
// them in the treasure chest. Idempotent — the value fingerprint dedups, so
// running it again adds nothing new. Everything it records is source="auto" and a
// FACT (a string of that shape was found here), not a verdict.

func (s *Server) backfillLootFromFindings(ctx context.Context) (findingsScanned int, lootItems int, err error) {
	findings, err := s.m.PG().ListFindings(10000)
	if err != nil {
		return 0, 0, err
	}
	ids := map[int64]bool{}
	record := func(secs []scannedSecret, loc, note string, findingID int64, taskID *int64) {
		for _, sec := range secs {
			fid := findingID
			l, ierr := s.m.PG().InsertLoot(db.LootInput{
				Kind: sec.Kind, Label: sec.Label, SecretValue: sec.Value,
				Location: loc, Source: "auto", Note: note,
				FindingID: &fid, TaskID: taskID,
			})
			if ierr == nil {
				ids[l.ID] = true
			}
		}
	}

	for _, f := range findings {
		findingsScanned++
		full := f
		if detail, derr := s.m.PG().GetFinding(f.ID); derr == nil && detail != nil {
			full = detail // adds the Report body, missing from list queries
		}
		text := strings.Join([]string{full.Summary, full.Evidence, full.Report, full.Counterevidence, full.ConfidenceRationale}, "\n")
		record(scanSecrets(text), fmt.Sprintf("finding #%d", f.ID), "backfilled from finding evidence", f.ID, f.TaskID)

		ft, terr := s.m.PG().GetFindingTraffic(ctx, f.ID)
		if terr != nil || ft == nil {
			continue
		}
		for _, b := range ft.Bindings {
			snap := b.Snapshot
			loc := snap.URL
			if loc == "" {
				loc = fmt.Sprintf("finding #%d", f.ID)
			}
			txt := strings.Join([]string{snap.ReqHead, snap.RespHead, snap.URL}, "\n")
			record(scanSecrets(txt), loc, "backfilled from captured traffic", f.ID, f.TaskID)
		}
	}
	return findingsScanned, len(ids), nil
}

func (s *Server) backfillLoot(w http.ResponseWriter, r *http.Request) {
	scanned, items, err := s.backfillLootFromFindings(r.Context())
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"findings_scanned": scanned, "loot_items": items})
}
