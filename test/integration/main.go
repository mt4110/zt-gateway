package main

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"time"
)

var clientNamePattern = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)

func validateClientName(name string) error {
	if !clientNamePattern.MatchString(name) {
		return errors.New("--client must contain only letters, digits, underscores or hyphens")
	}
	return nil
}

func filterBaseEnv(environ []string) map[string]string {
	env := make(map[string]string, len(environ))
	for _, kv := range environ {
		k, v, ok := strings.Cut(kv, "=")
		if !ok {
			continue
		}
		if strings.HasPrefix(k, "ZT_") || strings.HasPrefix(k, "SECURE_PACK_") {
			continue
		}
		env[k] = v
	}
	return env
}

func envSlice(base map[string]string, overrides map[string]string) []string {
	merged := make(map[string]string, len(base)+len(overrides))
	for k, v := range base {
		merged[k] = v
	}
	for k, v := range overrides {
		merged[k] = v
	}
	keys := make([]string, 0, len(merged))
	for k := range merged {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make([]string, 0, len(keys))
	for _, k := range keys {
		out = append(out, k+"="+merged[k])
	}
	return out
}

func extractFingerprint(colonsListing string) (string, error) {
	for _, line := range strings.Split(colonsListing, "\n") {
		if strings.HasPrefix(line, "fpr:") {
			parts := strings.Split(line, ":")
			if len(parts) > 9 && parts[9] != "" {
				return parts[9], nil
			}
		}
	}
	return "", errors.New("could not find fpr: line in gpg --list-secret-keys output")
}

func formatToolsLock(pins map[string]string) (string, error) {
	keys := []string{"gpg_sha256", "gpg_version", "tar_sha256", "tar_version"}
	var buf strings.Builder
	for _, k := range keys {
		v, ok := pins[k]
		if !ok {
			continue
		}
		encoded, err := json.Marshal(v)
		if err != nil {
			return "", err
		}
		buf.WriteString(k)
		buf.WriteByte('=')
		buf.Write(encoded)
		buf.WriteByte('\n')
	}
	return buf.String(), nil
}

func repoRoot() (string, error) {
	if _, file, _, ok := runtime.Caller(0); ok {
		candidate := filepath.Clean(filepath.Join(filepath.Dir(file), "..", ".."))
		if _, err := os.Stat(filepath.Join(candidate, "go.work")); err == nil {
			return candidate, nil
		}
	}
	dir, err := os.Getwd()
	if err != nil {
		return "", err
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.work")); err == nil {
			return dir, nil
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return "", errors.New("go.work not found")
		}
		dir = parent
	}
}

func isExecutableFile(path string) bool {
	info, err := os.Stat(path)
	if err != nil || info.IsDir() {
		return false
	}
	return info.Mode()&0o111 != 0
}

func copyFileWithMode(src, dst string) error {
	info, err := os.Stat(src)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return err
	}
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, info.Mode().Perm())
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		return err
	}
	return out.Close()
}

func sha256File(path string) (string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:]), nil
}

func runCmd(cwd string, baseEnv map[string]string, overrides map[string]string, expected int, name string, args ...string) (string, error) {
	cmd := exec.Command(name, args...)
	cmd.Dir = cwd
	cmd.Env = envSlice(baseEnv, overrides)
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	err := cmd.Run()
	exitCode := 0
	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			exitCode = exitErr.ExitCode()
		} else {
			return out.String(), fmt.Errorf("failed to run %s: %w", name, err)
		}
	}
	if exitCode != expected {
		return out.String(), fmt.Errorf("%s exited %d, expected %d:\n%s", name, exitCode, expected, out.String())
	}
	return out.String(), nil
}

func runIntegration(client string) error {
	if err := validateClientName(client); err != nil {
		return err
	}
	repo, err := repoRoot()
	if err != nil {
		return err
	}

	binary := os.Getenv("ZT_BIN")
	if binary == "" {
		cmd := exec.Command("nix", "build", ".#zt", "--no-link", "--print-out-paths")
		cmd.Dir = repo
		out, err := cmd.Output()
		if err != nil {
			return fmt.Errorf("nix build .#zt failed: %w", err)
		}
		binary = filepath.Join(strings.TrimSpace(string(out)), "bin", "zt")
	}
	binary, err = filepath.Abs(binary)
	if err != nil {
		return err
	}
	if resolved, err := filepath.EvalSymlinks(binary); err == nil {
		binary = resolved
	}
	if !isExecutableFile(binary) {
		return errors.New("ZT_BIN must name an executable zt binary")
	}

	toolPaths := make(map[string]string, 4)
	for _, tool := range []string{"gpg", "gpgconf", "tar", "go"} {
		p, err := exec.LookPath(tool)
		if err != nil {
			return fmt.Errorf("%s is required; run inside nix develop", tool)
		}
		toolPaths[tool] = p
	}

	// Keep test state for inspection. Never alter the checkout's keys or policy.
	tempDir, err := os.MkdirTemp("", "zt-integration-")
	if err != nil {
		return err
	}
	workspace := filepath.Join(tempDir, "workspace")
	if err := os.Mkdir(workspace, 0o755); err != nil {
		return err
	}

	lsCmd := exec.Command("git", "ls-files", "--cached", "--others", "--exclude-standard", "-z")
	lsCmd.Dir = repo
	filesRaw, err := lsCmd.Output()
	if err != nil {
		return fmt.Errorf("git ls-files failed: %w", err)
	}
	seen := make(map[string]struct{})
	for _, entry := range bytes.Split(filesRaw, []byte{0}) {
		name := string(entry)
		if name == "" {
			continue
		}
		if _, dup := seen[name]; dup {
			continue
		}
		seen[name] = struct{}{}
		source := filepath.Join(repo, name)
		linfo, err := os.Lstat(source)
		if err != nil || !linfo.Mode().IsRegular() {
			continue
		}
		target := filepath.Join(workspace, name)
		if err := copyFileWithMode(source, target); err != nil {
			return err
		}
	}

	gnupgHome := filepath.Join(tempDir, "gnupg")
	if err := os.Mkdir(gnupgHome, 0o700); err != nil {
		return err
	}

	masterKey := make([]byte, 32)
	if _, err := rand.Read(masterKey); err != nil {
		return err
	}
	env := filterBaseEnv(os.Environ())
	env["GNUPGHOME"] = gnupgHome
	env["ZT_NO_AUTO_SYNC"] = "1"
	env["ZT_LOCAL_SOR_DB_PATH"] = filepath.Join(tempDir, "sor.db")
	env["ZT_LOCAL_SOR_MASTER_KEY_B64"] = base64.StdEncoding.EncodeToString(masterKey)

	fmt.Printf("Integration workspace: %s\n", tempDir)
	defer func() {
		kill := exec.Command("gpgconf", "--kill", "gpg-agent")
		kill.Env = envSlice(env, nil)
		_ = kill.Run()
	}()

	batchPath := filepath.Join(tempDir, "key.batch")
	batchContent := strings.Join([]string{
		"Key-Type: EDDSA",
		"Key-Curve: ed25519",
		"Subkey-Type: ECDH",
		"Subkey-Curve: cv25519",
		"Name-Real: ZT Integration",
		"Name-Email: integration@example.invalid",
		"Expire-Date: 1d",
		"%no-protection",
		"%commit",
		"",
	}, "\n")
	if err := os.WriteFile(batchPath, []byte(batchContent), 0o600); err != nil {
		return err
	}
	if _, err := runCmd(workspace, env, nil, 0, "gpg", "--batch", "--gen-key", batchPath); err != nil {
		return err
	}
	listing, err := runCmd(workspace, env, nil, 0, "gpg", "--batch", "--with-colons", "--list-secret-keys")
	if err != nil {
		return err
	}
	fingerprint, err := extractFingerprint(listing)
	if err != nil {
		return err
	}
	env["ZT_SECURE_PACK_ROOT_PUBKEY_FINGERPRINTS"] = fingerprint
	env["ZT_SECURE_PACK_SIGNER_FINGERPRINTS"] = fingerprint

	packDir := filepath.Join(workspace, "tools", "secure-pack")
	// This trust root exists only in the fixture; production pins stay intact.
	if _, err := runCmd(workspace, env, nil, 0, "gpg", "--batch", "--yes", "--armor",
		"--output", filepath.Join(packDir, "ROOT_PUBKEY.asc"), "--export", fingerprint); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(packDir, "SIGNERS_ALLOWLIST.txt"), []byte(fingerprint+"\n"), 0o644); err != nil {
		return err
	}
	recipientsDir := filepath.Join(packDir, "recipients")
	if err := os.MkdirAll(recipientsDir, 0o755); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(recipientsDir, client+".txt"), []byte(fingerprint+"\n"), 0o644); err != nil {
		return err
	}

	lockPath := filepath.Join(packDir, "tools.lock")
	pins := make(map[string]string, 4)
	for _, tool := range []string{"gpg", "tar"} {
		sum, err := sha256File(toolPaths[tool])
		if err != nil {
			return err
		}
		pins[tool+"_sha256"] = sum
		verOut, err := runCmd(workspace, env, nil, 0, tool, "--version")
		if err != nil {
			return err
		}
		firstLine, _, _ := strings.Cut(verOut, "\n")
		pins[tool+"_version"] = strings.TrimSpace(firstLine)
	}
	lockContent, err := formatToolsLock(pins)
	if err != nil {
		return err
	}
	if err := os.WriteFile(lockPath, []byte(lockContent), 0o644); err != nil {
		return err
	}
	if _, err := runCmd(workspace, env, nil, 0, "gpg", "--batch", "--yes", "--armor",
		"--detach-sign", "-u", fingerprint, "--output", lockPath+".sig", lockPath); err != nil {
		return err
	}

	if err := os.WriteFile(
		filepath.Join(workspace, "policy", "scan_policy.toml"),
		[]byte("required_scanners = []\nrequire_clamav_db = false\n"),
		0o644,
	); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(workspace, "safe.txt"), []byte("This is safe test content.\n"), 0o644); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(workspace, "blocked.exe"), []byte("Executable test content\n"), 0o644); err != nil {
		return err
	}

	expiry := time.Now().UTC().Add(30 * time.Minute).Format(time.RFC3339)
	reason := fmt.Sprintf("incident=ci-smoketest;approved_by=ci;expires_at=%s", expiry)
	sendBase := []string{
		"send", "--client", client, "--allow-degraded-scan",
		"--break-glass-reason", reason, "--force-public",
	}

	// Exercise rejection first so any unexpectedly generated packet is visible.
	rejection, err := runCmd(workspace, env, nil, 1, binary, append(append([]string{}, sendBase...), "blocked.exe")...)
	if err != nil {
		return err
	}
	if !strings.Contains(rejection, "policy.extension_denied:.exe") {
		return fmt.Errorf("send failed for an unexpected reason:\n%s", rejection)
	}
	blockedPackets, err := filepath.Glob(filepath.Join(workspace, "bundle_*.spkg.tgz"))
	if err != nil {
		return err
	}
	if len(blockedPackets) != 0 {
		return errors.New("blocked file unexpectedly produced a packet")
	}
	fmt.Println("PASS: blocked extension produces no packet")

	if _, err := runCmd(workspace, env, nil, 0, binary, append(append([]string{}, sendBase...), "safe.txt")...); err != nil {
		return err
	}
	packets, err := filepath.Glob(filepath.Join(workspace, fmt.Sprintf("bundle_%s_*.spkg.tgz", client)))
	if err != nil {
		return err
	}
	if len(packets) != 1 {
		return fmt.Errorf("expected one packet, got %d", len(packets))
	}
	if _, err := runCmd(workspace, env, nil, 0, binary, "verify", packets[0]); err != nil {
		return err
	}
	fmt.Println("PASS: encrypted packet creation and signature verification")

	rejection, err = runCmd(
		workspace,
		env,
		map[string]string{"ZT_SECURE_PACK_SIGNER_FINGERPRINTS": strings.Repeat("0", 40)},
		1,
		binary, "verify", packets[0],
	)
	if err != nil {
		return err
	}
	if !strings.Contains(rejection, "packet signer fingerprint mismatch") {
		return fmt.Errorf("verify failed for an unexpected reason:\n%s", rejection)
	}
	fmt.Println("PASS: mismatched signer pin is rejected")

	// Corrupt the signed tool lock without re-signing it: send must fail closed.
	existingLock, err := os.ReadFile(lockPath)
	if err != nil {
		return err
	}
	if err := os.WriteFile(lockPath, append(existingLock, []byte("# tampered\n")...), 0o644); err != nil {
		return err
	}
	rejection, err = runCmd(workspace, env, nil, 1, binary, append(append([]string{}, sendBase...), "safe.txt")...)
	if err != nil {
		return err
	}
	if !strings.Contains(rejection, "tools.lock signature verification failed") {
		return fmt.Errorf("send failed for an unexpected reason:\n%s", rejection)
	}
	afterTamper, err := filepath.Glob(filepath.Join(workspace, fmt.Sprintf("bundle_%s_*.spkg.tgz", client)))
	if err != nil {
		return err
	}
	sort.Strings(packets)
	sort.Strings(afterTamper)
	if strings.Join(afterTamper, "\n") != strings.Join(packets, "\n") {
		return errors.New("tampered tools.lock unexpectedly produced a packet")
	}
	fmt.Println("PASS: tampered tools.lock is rejected")
	return nil
}

func main() {
	client := flag.String("client", "local-smoketest", "name of the synthetic test recipient")
	flag.Parse()
	if err := runIntegration(*client); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
