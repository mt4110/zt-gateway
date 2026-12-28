package main

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"strings"
)

type setupCheck struct {
	Name   string `json:"name"`
	Status string `json:"status"`
}

type setupOutput struct {
	OK        *bool          `json:"ok"`
	ErrorCode any            `json:"error_code"`
	Checks    []setupCheck   `json:"checks"`
	Resolved  map[string]any `json:"resolved"`
}

func localSorKeyB64(scope string) string {
	s := strings.TrimSpace(scope)
	if s == "" {
		s = "fixture"
	}
	sum := sha256.Sum256([]byte("zt-local-sor-gate-key:" + s))
	return base64.StdEncoding.EncodeToString(sum[:])
}

func loadSetupOutput(path string) (setupOutput, map[string]string, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return setupOutput{}, nil, err
	}
	var data setupOutput
	if err := json.Unmarshal(raw, &data); err != nil {
		return setupOutput{}, nil, err
	}
	checks := make(map[string]string, len(data.Checks))
	for _, c := range data.Checks {
		checks[c.Name] = c.Status
	}
	return data, checks, nil
}

func verifyFixture(path string) error {
	data, checks, err := loadSetupOutput(path)
	if err != nil {
		return err
	}
	required := []string{
		"secure_pack_supply_chain_files",
		"secure_pack_root_pubkey_fingerprint",
		"secure_pack_tools_lock_signature",
	}
	var bad []string
	for _, name := range required {
		if checks[name] != "ok" {
			bad = append(bad, fmt.Sprintf("%s=%s", name, checks[name]))
		}
	}
	profile, _ := data.Resolved["profile"].(string)
	if len(bad) > 0 {
		return fmt.Errorf("zt setup fixture gate failed checks: %s", strings.Join(bad, ", "))
	}
	if profile != "internal" {
		return fmt.Errorf("zt setup fixture gate failed: resolved.profile=%q (want 'internal')", profile)
	}
	fmt.Println("zt setup --json fixture gate OK")
	return nil
}

func verifyActual(path string, strict bool) error {
	data, checks, err := loadSetupOutput(path)
	if err != nil {
		return err
	}
	required := []string{
		"secure_pack_supply_chain_files",
		"secure_pack_root_pubkey_fingerprint",
		"secure_pack_tools_lock_signature",
	}
	var bad []string
	for _, name := range required {
		if checks[name] != "ok" {
			bad = append(bad, fmt.Sprintf("%s=%s", name, checks[name]))
		}
	}
	pinMatchCount := 0
	if rawCount, ok := data.Resolved["pin_match_count"].(float64); ok {
		pinMatchCount = int(rawCount)
	}
	actualFpr := data.Resolved["actual_root_fingerprint"]
	pinSource := data.Resolved["pin_source"]
	profile, _ := data.Resolved["profile"].(string)

	var gateErrors []string
	if len(bad) > 0 {
		gateErrors = append(gateErrors, "required checks not ok: "+strings.Join(bad, ", "))
	}
	if pinMatchCount < 1 {
		gateErrors = append(gateErrors, fmt.Sprintf(
			"resolved.pin_match_count < 1 (pin_match_count=%d, actual_root_fingerprint=%v, pin_source=%v)",
			pinMatchCount, actualFpr, pinSource,
		))
	}
	if profile != "internal" {
		gateErrors = append(gateErrors, fmt.Sprintf("resolved.profile=%q (want 'internal')", profile))
	}

	if strict {
		if data.OK == nil || !*data.OK {
			gateErrors = append(gateErrors, fmt.Sprintf("strict mode: setup_ok=%v error_code=%v", formatBoolPtr(data.OK), data.ErrorCode))
		}
		for _, name := range []string{
			"secure_pack_root_pubkey_fingerprint",
			"team_boundary_signer_pin_consistency",
		} {
			if checks[name] != "ok" {
				gateErrors = append(gateErrors, fmt.Sprintf("strict mode: %s=%s (want ok)", name, checks[name]))
			}
		}
	}

	if len(gateErrors) > 0 {
		fmt.Println("zt setup --json actual repo gate FAILED")
		fmt.Println("gate_ok=false")
		for _, ge := range gateErrors {
			fmt.Printf("gate_error=%s\n", ge)
		}
		fmt.Printf("setup_ok=%v error_code=%v (informational)\n", formatBoolPtr(data.OK), data.ErrorCode)
		fmt.Printf("actual_root_fingerprint=%v\n", actualFpr)
		fmt.Printf("pin_source=%v\n", pinSource)
		fmt.Printf("pin_match_count=%d\n", pinMatchCount)
		fmt.Printf("profile=%s\n", profile)
		return fmt.Errorf("actual repo gate failed")
	}

	fmt.Println("zt setup --json actual repo gate OK")
	fmt.Println("gate_ok=true")
	fmt.Printf("setup_ok=%v error_code=%v (informational)\n", formatBoolPtr(data.OK), data.ErrorCode)
	fmt.Printf("actual_root_fingerprint=%v\n", actualFpr)
	fmt.Printf("pin_source=%v\n", pinSource)
	fmt.Printf("pin_match_count=%d\n", pinMatchCount)
	fmt.Printf("profile=%s\n", profile)
	return nil
}

func formatBoolPtr(v *bool) any {
	if v == nil {
		return nil
	}
	return *v
}

func isStrictEnv(val string) bool {
	switch strings.ToLower(strings.TrimSpace(val)) {
	case "1", "true", "yes", "on":
		return true
	default:
		return false
	}
}

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: zt-setup-json-gate <key|verify-fixture|verify-actual> [arg]")
		os.Exit(2)
	}
	switch os.Args[1] {
	case "key":
		scope := "fixture"
		if len(os.Args) >= 3 && strings.TrimSpace(os.Args[2]) != "" {
			scope = os.Args[2]
		}
		fmt.Println(localSorKeyB64(scope))
	case "verify-fixture":
		if len(os.Args) < 3 {
			fmt.Fprintln(os.Stderr, "missing json path")
			os.Exit(2)
		}
		if err := verifyFixture(os.Args[2]); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
	case "verify-actual":
		if len(os.Args) < 3 {
			fmt.Fprintln(os.Stderr, "missing json path")
			os.Exit(2)
		}
		if err := verifyActual(os.Args[2], isStrictEnv(os.Getenv("ZT_ACTUAL_GATE_STRICT"))); err != nil {
			os.Exit(1)
		}
	default:
		fmt.Fprintf(os.Stderr, "unknown subcommand: %s\n", os.Args[1])
		os.Exit(2)
	}
}
