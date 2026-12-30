package enpass2bw

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// AttachResult reports the outcome for one attachment file.
type AttachResult struct {
	File   string `json:"file"`
	Cipher string `json:"cipher"`
	Status string `json:"status"` // OK | NO-CIPHER | AMBIGUOUS | FAIL
	Detail string `json:"detail,omitempty"`
}

// UploadAttachments matches each extracted attachment to a single unambiguous
// Bitwarden cipher by normalized item title and uploads it via `bw`.
func UploadAttachments(dumpPath string, session string) (ok, fail, skipped int, err error) {
	raw, e := os.ReadFile(dumpPath)
	if e != nil {
		return 0, 0, 0, e
	}
	var dump VaultDump
	if e := json.Unmarshal(raw, &dump); e != nil {
		return 0, 0, 0, fmt.Errorf("invalid dump: %w", e)
	}

	env := environWithSession(session)
	bwBin, e := exec.LookPath("bw")
	if e != nil {
		return 0, 0, 0, fmt.Errorf("bw CLI not found in PATH")
	}

	out, e := runBW(env, bwBin, "list", "items")
	if e != nil {
		return 0, 0, 0, fmt.Errorf("bw list items: %w", e)
	}
	var ciphers []struct {
		ID   string `json:"id"`
		Name string `json:"name"`
	}
	if e := json.Unmarshal([]byte(out), &ciphers); e != nil {
		return 0, 0, 0, fmt.Errorf("bw list items output: %w", e)
	}
	norm := func(s string) string { return strings.ToLower(strings.TrimSpace(s)) }
	byTitle := map[string][]string{}
	for _, c := range ciphers {
		k := norm(c.Name)
		if k != "" {
			byTitle[k] = append(byTitle[k], c.ID)
		}
	}

	attDir := filepath.Join(filepath.Dir(dumpPath), "attachments")
	for _, ai := range dump.Attachments {
		base := sanitizeAttachmentName(ai.File)
		path := filepath.Join(attDir, base)
		if _, e := os.Stat(path); e != nil {
			fmt.Printf("FAIL  %-45s file missing: %v\n", base, e)
			fail++
			continue
		}
		title := ai.ItemTitle
		hits := byTitle[norm(title)]
		if len(hits) == 0 {
			fmt.Printf("SKIP  %-45s no cipher named %q\n", base, title)
			skipped++
			continue
		}
		if len(hits) > 1 {
			fmt.Printf("SKIP  %-45s ambiguous: %d ciphers named %q\n", base, len(hits), title)
			skipped++
			continue
		}
		r := exec.Command(bwBin, "create", "attachment", "--itemid", hits[0], "--file", path)
		r.Env = env
		if e := r.Run(); e != nil {
			fmt.Printf("FAIL  %-45s -> %s: %v\n", base, title, e)
			fail++
			continue
		}
		fmt.Printf("OK    %-45s -> %s\n", base, title)
		ok++
	}
	return ok, fail, skipped, nil
}

func environWithSession(session string) []string {
	env := os.Environ()
	filtered := make([]string, 0, len(env)+2)
	for _, kv := range env {
		if strings.HasPrefix(kv, "BW_SESSION=") || strings.HasPrefix(kv, "BW_NOINTERACTION=") {
			continue
		}
		filtered = append(filtered, kv)
	}
	if session != "" {
		filtered = append(filtered, "BW_SESSION="+session)
	}
	return append(filtered, "BW_NOINTERACTION=true")
}

func runBW(env []string, args ...string) (string, error) {
	c := exec.Command(args[0], args[1:]...)
	c.Env = env
	b, e := c.Output()
	if e != nil {
		return "", e
	}
	return strings.TrimSpace(string(b)), nil
}
