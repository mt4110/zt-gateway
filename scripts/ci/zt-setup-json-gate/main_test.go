package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLocalSorKeyB64(t *testing.T) {
	// Matches sha256("zt-local-sor-gate-key:fixture") base64-encoded.
	got := localSorKeyB64("fixture")
	if len(got) != 44 {
		t.Fatalf("expected 44-char base64 sha256, got %q (len %d)", got, len(got))
	}
	if localSorKeyB64("") != got {
		t.Fatal("empty scope should default to fixture")
	}
	if localSorKeyB64("actual") == got {
		t.Fatal("distinct scopes must produce distinct keys")
	}
}

func TestVerifyFixtureAndActual(t *testing.T) {
	dir := t.TempDir()
	goodPath := filepath.Join(dir, "good.json")
	goodJSON := `{
		"ok": true,
		"error_code": null,
		"checks": [
			{"name": "secure_pack_supply_chain_files", "status": "ok"},
			{"name": "secure_pack_root_pubkey_fingerprint", "status": "ok"},
			{"name": "secure_pack_tools_lock_signature", "status": "ok"},
			{"name": "team_boundary_signer_pin_consistency", "status": "ok"}
		],
		"resolved": {
			"profile": "internal",
			"pin_match_count": 1,
			"actual_root_fingerprint": "ABCDEF",
			"pin_source": "env"
		}
	}`
	if err := os.WriteFile(goodPath, []byte(goodJSON), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := verifyFixture(goodPath); err != nil {
		t.Fatalf("verifyFixture(good) failed: %v", err)
	}
	if err := verifyActual(goodPath, true); err != nil {
		t.Fatalf("verifyActual(good, strict) failed: %v", err)
	}

	badPath := filepath.Join(dir, "bad.json")
	badJSON := `{
		"ok": false,
		"checks": [{"name": "secure_pack_supply_chain_files", "status": "fail"}],
		"resolved": {"profile": "public", "pin_match_count": 0}
	}`
	if err := os.WriteFile(badPath, []byte(badJSON), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := verifyFixture(badPath); err == nil {
		t.Fatal("verifyFixture(bad) should fail")
	}
	if err := verifyActual(badPath, false); err == nil {
		t.Fatal("verifyActual(bad) should fail")
	}
}
