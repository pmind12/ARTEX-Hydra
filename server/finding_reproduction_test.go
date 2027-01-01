package server

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/traffic"
)

func TestParseReproMode(t *testing.T) {
	cases := map[string]reproMode{
		"":           reproOff,
		"0":          reproOff,
		"off":        reproOff,
		"False":      reproOff,
		"no":         reproOff,
		"safe":       reproSafe,
		"idempotent": reproSafe,
		"1":          reproAll,
		"all":        reproAll,
		"on":         reproAll,
		"true":       reproAll,
		" SAFE ":     reproSafe,
	}
	for in, want := range cases {
		if got := parseReproMode(in); got != want {
			t.Errorf("parseReproMode(%q) = %d, want %d", in, got, want)
		}
	}
}

func TestIdempotentMethod(t *testing.T) {
	for _, m := range []string{"GET", "get", "HEAD", "OPTIONS", " Get "} {
		if !idempotentMethod(m) {
			t.Errorf("idempotentMethod(%q) = false, want true", m)
		}
	}
	for _, m := range []string{"POST", "PUT", "DELETE", "PATCH", ""} {
		if idempotentMethod(m) {
			t.Errorf("idempotentMethod(%q) = true, want false", m)
		}
	}
}

func TestParseHeadHeadersSkipsRequestLine(t *testing.T) {
	head := "POST /login HTTP/1.1\nHost: t.example\nAuthorization: Bearer z\n\nContent-Type: application/json\n"
	got := parseHeadHeaders(head)
	want := []traffic.ReplayHeader{
		{Name: "Host", Value: "t.example"},
		{Name: "Authorization", Value: "Bearer z"},
		{Name: "Content-Type", Value: "application/json"},
	}
	if len(got) != len(want) {
		t.Fatalf("parsed %d headers, want %d: %+v", len(got), len(want), got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("header %d = %+v, want %+v", i, got[i], want[i])
		}
	}
}

func TestBuildReplayRequestDropsHostAndEncoding(t *testing.T) {
	snap := db.TrafficEvidenceSnapshot{
		Method:  "GET",
		URL:     "https://t.example/x",
		ReqHead: "GET /x HTTP/1.1\nHost: t.example\nAccept-Encoding: gzip, br\nAuthorization: Bearer z\nCookie: a=b\n",
	}
	req, err := buildReplayRequest(nil, snap)
	if err != nil {
		t.Fatal(err)
	}
	if req.Method != "GET" || req.URL != "https://t.example/x" {
		t.Fatalf("method/url = %q %q", req.Method, req.URL)
	}
	for _, h := range req.Headers {
		if h.Name == "Host" || h.Name == "Accept-Encoding" {
			t.Errorf("header %q should have been dropped", h.Name)
		}
	}
	if len(req.Headers) != 2 {
		t.Fatalf("kept %d headers, want 2 (Authorization, Cookie): %+v", len(req.Headers), req.Headers)
	}
}

func TestBuildReplayRequestBodyWithoutStore(t *testing.T) {
	snap := db.TrafficEvidenceSnapshot{Method: "POST", URL: "https://t.example/x", ReqHash: "deadbeef", ReqLen: 4}
	if _, err := buildReplayRequest(nil, snap); err == nil {
		t.Fatal("want error when a request body is referenced but no store is provided")
	}
}

func TestFreshResponseBody(t *testing.T) {
	res := traffic.ReplayResult{Raw: "HTTP/1.1 200 OK\nContent-Type: text/plain\n\nuser   admin\tfound"}
	bb := freshResponseBody(res)
	if bb.nonText || bb.truncated {
		t.Fatalf("unexpected flags: %+v", bb)
	}
	if bb.text != "user admin found" {
		t.Fatalf("text = %q, want normalized %q", bb.text, "user admin found")
	}

	bin := freshResponseBody(traffic.ReplayResult{Raw: "HTTP/1.1 200 OK\n\nok\x00binary"})
	if !bin.nonText {
		t.Fatalf("NUL body should be non-text: %+v", bin)
	}

	trunc := freshResponseBody(traffic.ReplayResult{Raw: "HTTP/1.1 200 OK\n\npartial", Truncated: true})
	if !trunc.truncated {
		t.Fatalf("truncated flag should carry through: %+v", trunc)
	}
}

// replayOK returns a canned text/plain response with the given body.
func replayOK(body string) func(context.Context, traffic.ReplayRequest) (traffic.ReplayResult, error) {
	return func(context.Context, traffic.ReplayRequest) (traffic.ReplayResult, error) {
		return traffic.ReplayResult{Status: 200, Raw: "HTTP/1.1 200 OK\nContent-Type: text/plain\n\n" + body}, nil
	}
}

func proofBinding(method string) db.FindingTrafficBinding {
	return db.FindingTrafficBinding{
		Role:     "proof",
		Snapshot: db.TrafficEvidenceSnapshot{Method: method, URL: "https://t.example/x", ReqHead: method + " /x HTTP/1.1\nHost: t.example\n"},
	}
}

func TestReproduceQuotesVerifiedWhenQuotePresent(t *testing.T) {
	status, note := reproduceQuotes(context.Background(), replayOK("dump: admin:secret999 end"),
		nil, []db.FindingTrafficBinding{proofBinding("GET")}, []string{"admin:secret999"}, reproAll)
	if status != db.VerificationVerified || note != "" {
		t.Fatalf("status=%s note=%q, want verified", status, note)
	}
}

func TestReproduceQuotesUnverifiedWhenQuoteGone(t *testing.T) {
	status, note := reproduceQuotes(context.Background(), replayOK("patched: access denied"),
		nil, []db.FindingTrafficBinding{proofBinding("GET")}, []string{"admin:secret999"}, reproAll)
	if status != db.VerificationUnverified || !strings.HasPrefix(note, "quote not reproduced in live response:") {
		t.Fatalf("status=%s note=%q, want unverified live-reproduction miss", status, note)
	}
}

func TestReproduceQuotesSafeModeSkipsStateChanging(t *testing.T) {
	status, note := reproduceQuotes(context.Background(), replayOK("whatever"),
		nil, []db.FindingTrafficBinding{proofBinding("POST")}, []string{"admin:secret999"}, reproSafe)
	if status != db.VerificationNotAssessed || !strings.Contains(note, "no idempotent proof request") {
		t.Fatalf("status=%s note=%q, want not_assessed (nothing safe to re-run)", status, note)
	}
}

func TestReproduceQuotesSafeModeRunsIdempotent(t *testing.T) {
	status, _ := reproduceQuotes(context.Background(), replayOK("token=admin:secret999"),
		nil, []db.FindingTrafficBinding{proofBinding("GET")}, []string{"admin:secret999"}, reproSafe)
	if status != db.VerificationVerified {
		t.Fatalf("status=%s, want verified", status)
	}
}

func TestReproduceQuotesFailClosedOnReplayError(t *testing.T) {
	fail := func(context.Context, traffic.ReplayRequest) (traffic.ReplayResult, error) {
		return traffic.ReplayResult{}, errors.New("dial tcp: connection refused")
	}
	status, note := reproduceQuotes(context.Background(), fail,
		nil, []db.FindingTrafficBinding{proofBinding("GET")}, []string{"admin:secret999"}, reproAll)
	if status != db.VerificationNotAssessed || !strings.HasPrefix(note, "live reproduction failed:") {
		t.Fatalf("status=%s note=%q, want not_assessed on replay error", status, note)
	}
}

func TestReproduceQuotesNonTextResponse(t *testing.T) {
	binary := func(context.Context, traffic.ReplayRequest) (traffic.ReplayResult, error) {
		return traffic.ReplayResult{Raw: "HTTP/1.1 200 OK\n\n\x00\x01\x02"}, nil
	}
	status, note := reproduceQuotes(context.Background(), binary,
		nil, []db.FindingTrafficBinding{proofBinding("GET")}, []string{"admin:secret999"}, reproAll)
	if status != db.VerificationNotAssessed || note != "non-text live reproduction response" {
		t.Fatalf("status=%s note=%q, want not_assessed non-text", status, note)
	}
}

func TestReproduceQuotesTruncatedResponse(t *testing.T) {
	trunc := func(context.Context, traffic.ReplayRequest) (traffic.ReplayResult, error) {
		return traffic.ReplayResult{Raw: "HTTP/1.1 200 OK\n\nsome prefix without the quote", Truncated: true}, nil
	}
	status, note := reproduceQuotes(context.Background(), trunc,
		nil, []db.FindingTrafficBinding{proofBinding("GET")}, []string{"admin:secret999"}, reproAll)
	if status != db.VerificationNotAssessed || !strings.Contains(note, "read cap") {
		t.Fatalf("status=%s note=%q, want not_assessed read-cap", status, note)
	}
}
