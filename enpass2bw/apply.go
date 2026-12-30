package enpass2bw

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"strings"
)

// PasskeyApplyResult reports the outcome for one passkey.
type PasskeyApplyResult struct {
	RP     string `json:"rp"`
	Item   string `json:"item"`
	Status string `json:"status"` // updated | already-present | no-cipher | ambiguous | error
	Error  string `json:"error,omitempty"`
}

func bwRun(env []string, args ...string) (string, string, error) {
	cmd := exec.Command("bw", args...)
	cmd.Env = env
	var out, errb strings.Builder
	cmd.Stdout = &out
	cmd.Stderr = &errb
	err := cmd.Run()
	return out.String(), errb.String(), err
}

// indexCiphersByTitle indexes Bitwarden ciphers by lowercased trimmed name,
// keeping track of duplicate titles so callers never silently attach to the
// wrong item.
func indexCiphersByTitle(items []map[string]any) map[string][]map[string]any {
	byTitle := map[string][]map[string]any{}
	for _, it := range items {
		if name, ok := it["name"].(string); ok {
			key := strings.ToLower(strings.TrimSpace(name))
			if key != "" {
				byTitle[key] = append(byTitle[key], it)
			}
		}
	}
	return byTitle
}

// matchCipher resolves an Enpass item title (and fallback rpId) to a single
// unambiguous Bitwarden cipher. It intentionally refuses to match generic TLD
// labels or duplicate titles.
func matchCipher(byTitle map[string][]map[string]any, title, rpID string) (map[string]any, string) {
	check := func(candidate string) (map[string]any, string, bool) {
		k := strings.ToLower(strings.TrimSpace(candidate))
		if k == "" {
			return nil, "", false
		}
		hits := byTitle[k]
		if len(hits) == 1 {
			return hits[0], "ok", true
		}
		if len(hits) > 1 {
			return nil, "ambiguous", true
		}
		return nil, "", false
	}

	if c, status, done := check(title); done {
		return c, status
	}
	if c, status, done := check(rpID); done {
		return c, status
	}
	// Only check the registrable domain label (never the TLD or short generic labels).
	parts := strings.Split(strings.ToLower(strings.TrimSpace(rpID)), ".")
	if len(parts) >= 2 {
		label := parts[len(parts)-2]
		if len(label) >= 4 {
			if c, status, done := check(label); done {
				return c, status
			}
		}
	}
	return nil, "no-cipher"
}

// ApplyPasskeys attaches converted fido2Credentials to their matching Bitwarden
// ciphers via the bw CLI.
func ApplyPasskeys(dumpPath, session string) ([]PasskeyApplyResult, int, error) {
	data, err := os.ReadFile(dumpPath)
	if err != nil {
		return nil, 0, err
	}
	var dump VaultDump
	if err := json.Unmarshal(data, &dump); err != nil {
		return nil, 0, fmt.Errorf("invalid dump: %w", err)
	}
	creds, err := ConvertPasskeys(&dump)
	if err != nil {
		return nil, 0, err
	}
	uuidTitle := map[string]string{}
	for _, it := range dump.Items {
		uuidTitle[it.UUID] = it.Title
	}

	env := environWithSession(session)

	itemsJSON, errS, err := bwRun(env, "list", "items")
	if err != nil {
		return nil, 0, fmt.Errorf("bw list items failed: %s", strings.TrimSpace(errS))
	}
	var items []map[string]any
	if err := json.Unmarshal([]byte(itemsJSON), &items); err != nil {
		return nil, 0, err
	}

	byTitle := indexCiphersByTitle(items)
	results := make([]PasskeyApplyResult, 0, creds.Count)
	okCount := 0

	for itemUUID, arr := range creds.ByItem {
		itemTitle := uuidTitle[itemUUID]
		if itemTitle == "" {
			itemTitle = itemUUID
		}
		for _, cred := range arr {
			res := PasskeyApplyResult{RP: cred.RpID, Item: itemTitle}

			cipher, matchStatus := matchCipher(byTitle, itemTitle, cred.RpID)
			if matchStatus != "ok" {
				res.Status = matchStatus
				if matchStatus == "ambiguous" {
					res.Error = fmt.Sprintf("multiple ciphers named %q — rename to disambiguate", itemTitle)
				}
				results = append(results, res)
				continue
			}
			name, _ := cipher["name"].(string)
			id, _ := cipher["id"].(string)
			res.Item = name

			login, ok := cipher["login"].(map[string]any)
			if !ok || login == nil {
				res.Status = "error"
				res.Error = fmt.Sprintf("cipher %q is not a login item (no login object)", name)
				results = append(results, res)
				continue
			}

			existing, _ := login["fido2Credentials"].([]any)
			if hasCredential(existing, cred.CredentialID) {
				res.Status = "already-present"
				results = append(results, res)
				continue
			}

			login["fido2Credentials"] = append(existing, cred)
			cipher["login"] = login

			editErrS, editErr := encodeAndEdit(env, id, cipher)
			if editErr != nil && !strings.Contains(editErrS, "out of date") {
				res.Status = "error"
				res.Error = strings.TrimSpace(editErrS)
				results = append(results, res)
				continue
			}
			if editErr != nil { // stale client: sync + retry once
				bwRun(env, "sync")
				listOut, listErrS, listErr := bwRun(env, "list", "items")
				if listErr != nil {
					res.Status = "error"
					res.Error = fmt.Sprintf("sync retry list failed: %s", strings.TrimSpace(listErrS))
					results = append(results, res)
					continue
				}
				var fresh []map[string]any
				if err := json.Unmarshal([]byte(listOut), &fresh); err != nil {
					res.Status = "error"
					res.Error = err.Error()
					results = append(results, res)
					continue
				}
				var freshCipher map[string]any
				for _, it := range fresh {
					if it["id"] == id {
						freshCipher = it
						break
					}
				}
				if freshCipher == nil {
					res.Status = "error"
					res.Error = "cipher disappeared during retry"
					results = append(results, res)
					continue
				}
				lg, ok := freshCipher["login"].(map[string]any)
				if !ok || lg == nil {
					res.Status = "error"
					res.Error = "fresh cipher has no login object"
					results = append(results, res)
					continue
				}
				ex2, _ := lg["fido2Credentials"].([]any)
				if hasCredential(ex2, cred.CredentialID) {
					res.Status = "already-present"
					results = append(results, res)
					continue
				}
				lg["fido2Credentials"] = append(ex2, cred)
				freshCipher["login"] = lg
				es2, e2 := encodeAndEdit(env, id, freshCipher)
				if e2 != nil {
					res.Status = "error"
					res.Error = strings.TrimSpace(es2)
					results = append(results, res)
					continue
				}
				// Update cached copy so subsequent passkeys on the same item stay consistent.
				cipher = freshCipher
			}
			res.Status = "updated"
			okCount++
			results = append(results, res)
		}
	}
	return results, okCount, nil
}

func hasCredential(existing []any, credID string) bool {
	for _, e := range existing {
		em, ok := e.(map[string]any)
		if ok && em["credentialId"] == credID {
			return true
		}
	}
	return false
}

func encodeAndEdit(env []string, id string, cipher map[string]any) (string, error) {
	payload, err := json.Marshal(cipher)
	if err != nil {
		return err.Error(), err
	}
	cmd := exec.Command("bw", "encode")
	cmd.Env = env
	cmd.Stdin = strings.NewReader(string(payload))
	encoded, err := cmd.Output()
	if err != nil {
		return err.Error(), err
	}
	_, editErrS, editErr := bwRun(env, "edit", "item", id, strings.TrimSpace(string(encoded)))
	return editErrS, editErr
}
