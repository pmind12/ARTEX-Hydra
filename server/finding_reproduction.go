package server

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"os"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/evidence"
	"github.com/Autumn-27/artex/traffic"
)

// Live-reproduction verification gate (S1+).
//
// The static receipt check (assessFindingVerification) confirms the evidence
// quotes appear in a response body captured at discovery time. That proves the
// agent saw the behavior once, but a finding can go stale between discovery and
// report. With ARTEX_VERIFY_REQUIRE_REPRODUCTION set, a finding reaches
// "verified" only after a bound proof request is re-sent *live* through the
// recording proxy and the same quotes appear in the freshly returned response.
//
// The replay goes through the same proxy as every agent request, so it inherits
// the scope and target gates and the noise governor; nothing here reaches a
// target the platform would otherwise refuse. The gate fails closed: an
// unreachable target, a refused destination or an unreadable response yields
// not_assessed, never a false "verified".
//
// Re-sending a proof request can repeat a state-changing action, so the gate is
// off by default and, in "safe" mode, re-runs only idempotent methods.

type reproMode int

const (
	reproOff  reproMode = iota // default: trust the captured proof body, no live re-run
	reproSafe                  // re-run only idempotent (GET/HEAD/OPTIONS) proof requests
	reproAll                   // re-run any bound proof request, state-changing ones included
)

// envReproduction selects the reproduction gate: unset/"0"/"off"/"false" is off,
// "safe"/"idempotent" re-runs only idempotent methods, anything else ("1",
// "all", "on", ...) re-runs every bound proof request.
const envReproduction = "ARTEX_VERIFY_REQUIRE_REPRODUCTION"

// reproReplayTimeout bounds one live re-run. Kept below the operator replay
// endpoint's 60s so a slow target cannot stall report writing for a full minute.
const reproReplayTimeout = 45 * time.Second

func parseReproMode(v string) reproMode {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "", "0", "off", "false", "no":
		return reproOff
	case "safe", "idempotent":
		return reproSafe
	default:
		return reproAll
	}
}

// reproductionMode returns the active gate mode. The override is test-only; in
// production the environment is read on every write, so switching the gate off
// stops an already-running server from re-running requests on the next report.
func (s *Server) reproductionMode() reproMode {
	if s.reproModeOverride != nil {
		return *s.reproModeOverride
	}
	return parseReproMode(os.Getenv(envReproduction))
}

// replayForVerify is the replay used by the gate: the injected seam in tests,
// otherwise a live replay through the recording proxy.
func (s *Server) replayForVerify(ctx context.Context, req traffic.ReplayRequest) (traffic.ReplayResult, error) {
	if s.verifyReplay != nil {
		return s.verifyReplay(ctx, req)
	}
	tr := s.m.Traffic()
	if tr == nil {
		return traffic.ReplayResult{}, errors.New("traffic disabled")
	}
	return tr.Replay(ctx, req)
}

// idempotentMethod reports whether re-sending method is expected to be free of
// side effects. PUT and DELETE are idempotent per HTTP semantics but mutate
// state, so they are treated as unsafe to re-run.
func idempotentMethod(method string) bool {
	switch strings.ToUpper(strings.TrimSpace(method)) {
	case http.MethodGet, http.MethodHead, http.MethodOptions:
		return true
	}
	return false
}

// reproduceQuotes re-runs the bound proof requests and reports whether the
// checked quotes still appear in the fresh responses. It is a free function
// taking its replay and store so the matching logic is testable without a
// Manager: pass proofs with no request body to keep store unused.
func reproduceQuotes(
	ctx context.Context,
	replay func(context.Context, traffic.ReplayRequest) (traffic.ReplayResult, error),
	store *evidence.Store,
	proofs []db.FindingTrafficBinding,
	checked []string,
	mode reproMode,
) (status, note string) {
	var fresh []boundBody
	replayed := 0
	for _, b := range proofs {
		snap := b.Snapshot
		if mode == reproSafe && !idempotentMethod(snap.Method) {
			continue // a state-changing proof is not re-run in safe mode
		}
		req, err := buildReplayRequest(store, snap)
		if err != nil {
			return db.VerificationNotAssessed, "reproduction request unreadable: " + err.Error()
		}
		rctx, cancel := context.WithTimeout(ctx, reproReplayTimeout)
		res, err := replay(rctx, req)
		cancel()
		if err != nil {
			// Unreachable, refused by scope/target gate, or invalid: fail closed.
			return db.VerificationNotAssessed, "live reproduction failed: " + err.Error()
		}
		fresh = append(fresh, freshResponseBody(res))
		replayed++
	}
	if replayed == 0 {
		return db.VerificationNotAssessed,
			"reproduction required but no idempotent proof request to re-run safely (set " +
				envReproduction + "=all to re-run state-changing requests)"
	}
	for _, q := range checked {
		nq := normalizeEvidenceText(q)
		if nq != "" && quoteInBodies(nq, fresh) {
			continue
		}
		for _, bb := range fresh {
			if bb.nonText {
				return db.VerificationNotAssessed, "non-text live reproduction response"
			}
		}
		for _, bb := range fresh {
			if bb.truncated {
				return db.VerificationNotAssessed, "quote not found within read cap of live reproduction response"
			}
		}
		return db.VerificationUnverified, "quote not reproduced in live response: " + shortQuote(q)
	}
	return db.VerificationVerified, ""
}

// buildReplayRequest reconstructs the replayable request from a bound snapshot:
// method and URL from the snapshot, request headers parsed from ReqHead, and the
// request body (if any) read through the evidence store. Host is dropped (the URL
// defines it) and Accept-Encoding is dropped so the fresh response is identity and
// the quote check sees text. Framing headers are recomputed by the replay layer.
func buildReplayRequest(store *evidence.Store, snap db.TrafficEvidenceSnapshot) (traffic.ReplayRequest, error) {
	req := traffic.ReplayRequest{Method: snap.Method, URL: snap.URL}
	for _, h := range parseHeadHeaders(snap.ReqHead) {
		switch http.CanonicalHeaderKey(h.Name) {
		case "Host", "Accept-Encoding":
			continue
		}
		req.Headers = append(req.Headers, h)
	}
	if snap.ReqHash != "" && snap.ReqLen > 0 {
		if store == nil {
			return req, errors.New("no evidence store for request body")
		}
		f, _, err := store.OpenBody(snap, "request")
		if err != nil {
			return req, err
		}
		defer f.Close()
		body, err := io.ReadAll(io.LimitReader(f, verificationReadCap+1))
		if err != nil {
			return req, err
		}
		req.Body = body
	}
	return req, nil
}

// parseHeadHeaders extracts header lines from a recorded request head. The
// request line (and any other line whose name is not a valid field token, e.g.
// one carrying spaces) is skipped, so only real headers survive.
func parseHeadHeaders(head string) []traffic.ReplayHeader {
	var out []traffic.ReplayHeader
	for _, ln := range strings.Split(head, "\n") {
		ln = strings.TrimRight(ln, "\r")
		if strings.TrimSpace(ln) == "" {
			continue
		}
		name, val, ok := strings.Cut(ln, ":")
		if !ok {
			continue
		}
		name = strings.TrimSpace(name)
		if !isFieldName(name) {
			continue // request line or malformed: not a header
		}
		out = append(out, traffic.ReplayHeader{Name: name, Value: strings.TrimSpace(val)})
	}
	return out
}

// isFieldName reports whether s is a non-empty RFC 9110 field-name token. The
// replay layer validates again; this only separates headers from the request
// line when parsing a recorded head.
func isFieldName(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		case strings.IndexByte("!#$%&'*+-.^_`|~", c) >= 0:
		default:
			return false
		}
	}
	return true
}

// freshResponseBody extracts the response body from a replay result and
// normalizes it for the substring check, mirroring readBoundResponse. The
// replay's Raw is "<proto> <status>\n<headers>\n<body>", so the body is whatever
// follows the first blank-line separator. Content-Encoding is decoded
// defensively in case a target compressed despite no Accept-Encoding being sent.
func freshResponseBody(res traffic.ReplayResult) boundBody {
	_, body, _ := strings.Cut(res.Raw, "\n\n")
	raw := []byte(body)
	if dec, cut, err := decodeEvidenceBody(replayRespHead(res.Headers), raw, verificationReadCap); err == nil {
		raw = dec
		if cut {
			res.Truncated = true
		}
	}
	var bb boundBody
	bb.truncated = res.Truncated
	if bytes.IndexByte(raw, 0) >= 0 || !utf8.Valid(raw) {
		bb.nonText = true
		return bb
	}
	bb.text = normalizeEvidenceText(string(raw))
	return bb
}

// replayRespHead renders the replay response headers as a head block so
// decodeEvidenceBody can read the Content-Encoding.
func replayRespHead(headers []traffic.ReplayHeader) string {
	var b strings.Builder
	for _, h := range headers {
		b.WriteString(h.Name)
		b.WriteString(": ")
		b.WriteString(h.Value)
		b.WriteByte('\n')
	}
	return b.String()
}
