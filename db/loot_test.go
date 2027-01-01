package db

import "testing"

func openLootDB(t *testing.T) *DB {
	t.Helper()
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	return d
}

func TestInsertLootRoundTripAndUpsert(t *testing.T) {
	d := openLootDB(t)
	defer d.Close()

	in := LootInput{Kind: "api_key", Label: "TestLootKey", SecretValue: "AKIA-secret-123", Location: "https://t.example/loot", Username: "svc"}
	l, err := d.InsertLoot(in)
	if err != nil {
		t.Fatalf("InsertLoot: %v", err)
	}
	defer d.DeleteLoot(l.ID)
	if l.ID == 0 || l.Kind != "api_key" || l.Source != "agent" {
		t.Fatalf("unexpected loot: %+v", l)
	}

	// Value decrypts back to what we stored.
	got, err := d.GetLoot(l.ID)
	if err != nil {
		t.Fatalf("GetLoot: %v", err)
	}
	if got.SecretValue != "AKIA-secret-123" {
		t.Fatalf("value did not round-trip: got %q", got.SecretValue)
	}

	// Dedup is by value: the SAME value re-inserted collapses to the same row
	// (and refreshes metadata), even from a different label/location.
	same := in
	same.Label = "DifferentLabel"
	same.Note = "re-found"
	l2, err := d.InsertLoot(same)
	if err != nil {
		t.Fatalf("InsertLoot same value: %v", err)
	}
	if l2.ID != l.ID {
		t.Fatalf("same value should dedup to one row: %d vs %d", l2.ID, l.ID)
	}

	// A DIFFERENT value is a new row (e.g. a rotated secret — we keep both).
	diff := in
	diff.SecretValue = "AKIA-rotated-456"
	l3, err := d.InsertLoot(diff)
	if err != nil {
		t.Fatalf("InsertLoot different value: %v", err)
	}
	defer d.DeleteLoot(l3.ID)
	if l3.ID == l.ID {
		t.Fatalf("a different value must not collapse onto the existing row")
	}
}

func TestListLootKindFilter(t *testing.T) {
	d := openLootDB(t)
	defer d.Close()

	a, err := d.InsertLoot(LootInput{Kind: "token", Label: "FilterTok", SecretValue: "tok-1"})
	if err != nil {
		t.Fatalf("insert a: %v", err)
	}
	defer d.DeleteLoot(a.ID)
	b, err := d.InsertLoot(LootInput{Kind: "secret", Label: "FilterSec", SecretValue: "sec-1"})
	if err != nil {
		t.Fatalf("insert b: %v", err)
	}
	defer d.DeleteLoot(b.ID)

	toks, err := d.ListLoot(LootFilter{Kind: "token"})
	if err != nil {
		t.Fatalf("ListLoot: %v", err)
	}
	for _, l := range toks {
		if l.Kind != "token" {
			t.Fatalf("kind filter leaked a %q row", l.Kind)
		}
	}
	var sawA, sawB bool
	for _, l := range toks {
		if l.ID == a.ID {
			sawA = true
		}
		if l.ID == b.ID {
			sawB = true
		}
	}
	if !sawA {
		t.Fatal("token filter missed the token row")
	}
	if sawB {
		t.Fatal("token filter returned a secret row")
	}
}

func TestLootInputValidation(t *testing.T) {
	d := openLootDB(t)
	defer d.Close()

	if _, err := d.InsertLoot(LootInput{Kind: "secret", Label: "", SecretValue: "x"}); err == nil {
		t.Fatal("empty label should be rejected")
	}
	if _, err := d.InsertLoot(LootInput{Kind: "secret", Label: "y", SecretValue: ""}); err == nil {
		t.Fatal("empty value should be rejected")
	}
	if _, err := d.InsertLoot(LootInput{Kind: "bogus", Label: "y", SecretValue: "x"}); err == nil {
		t.Fatal("invalid kind should be rejected")
	}
	// Empty kind defaults to "secret".
	l, err := d.InsertLoot(LootInput{Kind: "", Label: "DefaultKind", SecretValue: "v"})
	if err != nil {
		t.Fatalf("default kind insert: %v", err)
	}
	defer d.DeleteLoot(l.ID)
	if l.Kind != "secret" {
		t.Fatalf("empty kind should default to secret, got %q", l.Kind)
	}
}
