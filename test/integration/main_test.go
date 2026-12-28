package main

import (
	"strings"
	"testing"
)

func TestValidateClientName(t *testing.T) {
	for _, valid := range []string{"local-smoketest", "client_01", "A9-z_"} {
		if err := validateClientName(valid); err != nil {
			t.Errorf("expected %q to be valid, got %v", valid, err)
		}
	}
	for _, invalid := range []string{"", "bad/name", "space name", "../escape", "a.b"} {
		if err := validateClientName(invalid); err == nil {
			t.Errorf("expected %q to be rejected", invalid)
		}
	}
}

func TestFilterBaseEnv(t *testing.T) {
	got := filterBaseEnv([]string{
		"PATH=/usr/bin",
		"ZT_BIN=/tmp/zt",
		"SECURE_PACK_KEY=secret",
		"HOME=/tmp/home",
	})
	if got["PATH"] != "/usr/bin" || got["HOME"] != "/tmp/home" {
		t.Fatalf("unexpected retained env: %v", got)
	}
	if _, exists := got["ZT_BIN"]; exists {
		t.Fatal("ZT_BIN should be stripped")
	}
	if _, exists := got["SECURE_PACK_KEY"]; exists {
		t.Fatal("SECURE_PACK_KEY should be stripped")
	}
}

func TestExtractFingerprint(t *testing.T) {
	sample := "sec:u:255:22:1111::::::scESC::::::23::0:\nfpr:::::::::0123456789ABCDEF0123456789ABCDEF01234567:\n"
	fpr, err := extractFingerprint(sample)
	if err != nil {
		t.Fatalf("extractFingerprint failed: %v", err)
	}
	if fpr != "0123456789ABCDEF0123456789ABCDEF01234567" {
		t.Fatalf("unexpected fingerprint: %q", fpr)
	}
	if _, err := extractFingerprint("sec:u:255\n"); err == nil {
		t.Fatal("expected error when fpr line is missing")
	}
}

func TestFormatToolsLock(t *testing.T) {
	out, err := formatToolsLock(map[string]string{
		"gpg_sha256":  "abc123",
		"gpg_version": "gpg (GnuPG) 2.4.5",
		"tar_sha256":  "def456",
		"tar_version": "tar (GNU tar) 1.35",
	})
	if err != nil {
		t.Fatalf("formatToolsLock failed: %v", err)
	}
	want := strings.Join([]string{
		`gpg_sha256="abc123"`,
		`gpg_version="gpg (GnuPG) 2.4.5"`,
		`tar_sha256="def456"`,
		`tar_version="tar (GNU tar) 1.35"`,
		"",
	}, "\n")
	if out != want {
		t.Fatalf("formatToolsLock mismatch:\ngot:\n%s\nwant:\n%s", out, want)
	}
}
