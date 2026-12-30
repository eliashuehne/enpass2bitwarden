package enpass2bw

import (
	"crypto/aes"
	"crypto/cipher"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"strings"
)

// BitwardenURI matches Bitwarden's bitwardenjson URI object schema.
type BitwardenURI struct {
	URI string `json:"uri"`
}

// BitwardenItem is one entry of the bitwardenjson import format.
type BitwardenItem struct {
	Type       int             `json:"type"` // 1=Login, 2=Secure Note, 3=Card, 4=Identity
	FolderID   string          `json:"folderId,omitempty"`
	Name       string          `json:"name"`
	Notes      string          `json:"notes,omitempty"`
	Favorite   bool            `json:"favorite"`
	Login      *BitwardenLogin `json:"login,omitempty"`
	SecureNote *BwSecureNote   `json:"secureNote,omitempty"`
	Fields     []BwField       `json:"fields,omitempty"`
}

// BwSecureNote marks type-2 secure note items.
type BwSecureNote struct {
	Type int `json:"type"`
}

// BitwardenLogin holds credential data for type-1 items.
type BitwardenLogin struct {
	URIs     []BitwardenURI `json:"uris,omitempty"`
	Username string         `json:"username,omitempty"`
	Password string         `json:"password,omitempty"`
	TOTP     string         `json:"totp,omitempty"`
}

// BwField is a custom field (0=text, 1=hidden, 2=boolean).
type BwField struct {
	Type  int    `json:"type"`
	Name  string `json:"name"`
	Value string `json:"value"`
}

// BwFolder represents a Bitwarden folder entry.
type BwFolder struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

// bitwardenExport is the top-level bitwardenjson document.
type bitwardenExport struct {
	Folders []BwFolder      `json:"folders,omitempty"`
	Items   []BitwardenItem `json:"items"`
}

// BuildBitwardenJSON converts an Enpass vault (raw .enpassdb or .enpassbackup)
// into the Bitwarden JSON import format, decrypting all sensitive fields,
// preserving notes, folders, favorites, URIs, and duplicate fields.
func BuildBitwardenJSON(vaultPath, masterPW, outPath string) (int, error) {
	extract := vaultPath
	if strings.HasSuffix(strings.ToLower(vaultPath), ".enpassbackup") {
		ex, err := extractBackup(vaultPath)
		if err != nil {
			return 0, err
		}
		defer os.RemoveAll(ex)
		vp, err := findVaultFile(ex)
		if err != nil {
			return 0, err
		}
		extract = vp
	}
	db, err := openVault(extract, masterPW)
	if err != nil {
		return 0, err
	}
	defer db.Close()

	// Optional: load folders if the schema has them.
	exp := bitwardenExport{}
	itemFolder := map[string]string{}
	if frows, ferr := db.Query(`SELECT uuid, title FROM folder WHERE deleted=0`); ferr == nil {
		for frows.Next() {
			var id, name string
			if frows.Scan(&id, &name) == nil && strings.TrimSpace(name) != "" {
				exp.Folders = append(exp.Folders, BwFolder{ID: id, Name: name})
			}
		}
		frows.Close()
	}
	if ifrows, iferr := db.Query(`SELECT item_uuid, folder_uuid FROM itemfolder`); iferr == nil {
		for ifrows.Next() {
			var iu, fu string
			if ifrows.Scan(&iu, &fu) == nil && itemFolder[iu] == "" {
				itemFolder[iu] = fu
			}
		}
		ifrows.Close()
	}

	// Load item metadata (notes, category, favorite) gracefully across schema variants.
	type itemMeta struct {
		title    string
		category string
		note     string
		favorite bool
	}
	metas := map[string]itemMeta{}
	hasExtended := true
	irows, err := db.Query(`SELECT uuid, title, COALESCE(category,''), COALESCE(note,''), COALESCE(favorite,0) FROM item WHERE deleted=0 AND trashed=0`)
	if err != nil {
		hasExtended = false
		irows, err = db.Query(`SELECT uuid, title, COALESCE(category,'') FROM item WHERE deleted=0 AND trashed=0`)
		if err != nil {
			return 0, err
		}
	}
	for irows.Next() {
		var u string
		var m itemMeta
		if hasExtended {
			var fav int
			if irows.Scan(&u, &m.title, &m.category, &m.note, &fav) == nil {
				m.favorite = fav != 0
				metas[u] = m
			}
		} else {
			if irows.Scan(&u, &m.title, &m.category) == nil {
				metas[u] = m
			}
		}
	}
	irows.Close()

	// Gather fields per item, keeping duplicates as custom fields instead of overwriting.
	type acc struct {
		item     BitwardenItem
		urls     []string
		user     string
		pass     string
		totp     string
		userDup  int
		passDup  int
		totpDup  int
		hasCreds bool
	}
	items := map[string]*acc{}
	ensureAcc := func(iu string, m itemMeta) *acc {
		a := items[iu]
		if a == nil {
			itemType := 1
			if strings.EqualFold(m.category, "note") {
				itemType = 2
			}
			a = &acc{
				item: BitwardenItem{
					Type:     itemType,
					FolderID: itemFolder[iu],
					Name:     m.title,
					Notes:    m.note,
					Favorite: m.favorite,
				},
			}
			items[iu] = a
		}
		return a
	}

	// Pre-populate items so note-only items with zero itemfield rows are never dropped.
	for iu, m := range metas {
		if m.title == "" {
			continue
		}
		if m.note != "" || strings.EqualFold(m.category, "note") {
			ensureAcc(iu, m)
		}
	}

	frows, err := db.Query(`SELECT f.item_uuid, f.label, f.value, i.key, f.type, COALESCE(f.sensitive,0)
		FROM itemfield f
		JOIN item i ON f.item_uuid = i.uuid
		WHERE f.deleted=0 AND i.deleted=0 AND i.trashed=0
		ORDER BY f.item_uuid, f.orde`)
	if err != nil {
		return 0, err
	}
	defer frows.Close()

	for frows.Next() {
		var iu, typ, label string
		var val, key []byte
		var sensFlag int
		if e := frows.Scan(&iu, &label, &val, &key, &typ, &sensFlag); e != nil {
			continue
		}
		m, ok := metas[iu]
		if !ok || m.title == "" {
			continue
		}
		a := ensureAcc(iu, m)

		sensitive := sensFlag != 0 || isSensitiveFieldType(typ)
		pt, ok := decodeFieldValue(typ, val, key, iu, sensitive)
		if !ok {
			if len(val) > 0 {
				Warn("could not decrypt sensitive field %q (%s) on %q, skipping", label, typ, m.title)
			}
			continue
		}
		if pt == "" {
			continue
		}

		switch typ {
		case "username":
			if a.user == "" {
				a.user = pt
				a.hasCreds = true
			} else {
				a.userDup++
				name := label
				if name == "" {
					name = fmt.Sprintf("Username %d", a.userDup+1)
				}
				a.item.Fields = append(a.item.Fields, BwField{Type: 0, Name: name, Value: pt})
			}
		case "password":
			if a.pass == "" {
				a.pass = pt
				a.hasCreds = true
			} else {
				a.passDup++
				name := label
				if name == "" {
					name = fmt.Sprintf("Password %d", a.passDup+1)
				}
				a.item.Fields = append(a.item.Fields, BwField{Type: 1, Name: name, Value: pt})
			}
		case "url":
			a.urls = append(a.urls, pt)
			a.hasCreds = true
		case "totp":
			if a.totp == "" {
				a.totp = pt
				a.hasCreds = true
			} else {
				a.totpDup++
				name := label
				if name == "" {
					name = fmt.Sprintf("TOTP %d", a.totpDup+1)
				}
				a.item.Fields = append(a.item.Fields, BwField{Type: 1, Name: name, Value: pt})
			}
		case "section":
			// ignore visual section separators
		default:
			if label == "" {
				label = typ
			}
			if label == "" {
				continue
			}
			ft := 0 // text
			if sensitive && typ != "email" && typ != "text" {
				ft = 1 // hidden
			}
			a.item.Fields = append(a.item.Fields, BwField{Type: ft, Name: label, Value: pt})
		}
	}

	for _, a := range items {
		if a.hasCreds {
			a.item.Type = 1
			var uris []BitwardenURI
			for _, u := range dedupe(a.urls) {
				uris = append(uris, BitwardenURI{URI: u})
			}
			a.item.Login = &BitwardenLogin{
				URIs:     uris,
				Username: a.user,
				Password: a.pass,
				TOTP:     normalizeTOTP(a.totp),
			}
		} else if a.item.Type == 2 {
			a.item.SecureNote = &BwSecureNote{Type: 0}
		} else if a.item.Notes == "" && len(a.item.Fields) == 0 {
			continue
		} else {
			a.item.Type = 2
			a.item.SecureNote = &BwSecureNote{Type: 0}
		}
		exp.Items = append(exp.Items, a.item)
	}
	if len(exp.Items) == 0 {
		return 0, fmt.Errorf("no items extracted")
	}
	data, err := json.MarshalIndent(exp, "", "  ")
	if err != nil {
		return 0, err
	}
	if err := os.WriteFile(outPath, data, 0600); err != nil {
		return 0, err
	}
	return len(exp.Items), nil
}

// decodeFieldValue decrypts AES-256-GCM hex blobs for sensitive fields.
// For TOTP, some Enpass versions store base32 or otpauth:// plaintext even when
// marked sensitive, so we try GCM decryption first and fall back only if the
// value is clearly not valid hex ciphertext.
func decodeFieldValue(typ string, val, itemKey []byte, uuid string, sensitive bool) (string, bool) {
	if len(val) == 0 {
		return "", true
	}
	s := string(val)
	if !sensitive {
		return s, true
	}
	if raw, derr := hex.DecodeString(strings.TrimSpace(s)); derr == nil && len(raw) >= 16 && len(itemKey) >= 44 {
		if pt, ok := decryptGCM(raw, itemKey, uuid); ok {
			return pt, true
		}
		// If TOTP happens to be valid hex-like length but fails GCM, don't leak ciphertext.
		if typ != "totp" {
			return "", false
		}
	}
	if typ == "totp" {
		trimmed := strings.TrimSpace(s)
		// Reject obvious raw hex ciphertext so we never import garbage as a TOTP secret.
		if len(trimmed) >= 32 && isHex(trimmed) {
			return "", false
		}
		return trimmed, true
	}
	return "", false
}

func isHex(s string) bool {
	if len(s)%2 != 0 {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil
}

func isSensitiveFieldType(t string) bool {
	switch t {
	case "password", "totp":
		return true
	}
	return false
}

// decryptGCM decrypts an itemfield value: AES-256-GCM with the item key
// (key=first 32 bytes, nonce=next 12) and AAD = hex(uuid without dashes).
func decryptGCM(blob, itemKey []byte, uuid string) (string, bool) {
	if len(itemKey) < 44 || len(blob) < 16 {
		return "", false
	}
	block, err := aes.NewCipher(itemKey[:32])
	if err != nil {
		return "", false
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", false
	}
	pt, err := gcm.Open(nil, itemKey[32:44], blob, hd(uuid))
	if err != nil {
		return "", false
	}
	return string(pt), true
}

func dedupe(in []string) []string {
	seen := map[string]bool{}
	out := []string{}
	for _, s := range in {
		if s != "" && !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

func normalizeTOTP(s string) string { return strings.TrimSpace(s) }

// RunBWImport shells out to `bw import bitwardenjson <path>` using BW_SESSION.
func RunBWImport(jsonPath string) error {
	session := os.Getenv("BW_SESSION")
	if session == "" {
		return fmt.Errorf("BW_SESSION not set — run: export BW_SESSION=$(bw unlock --raw)")
	}
	cmd := exec.Command("bw", "import", "bitwardenjson", jsonPath)
	cmd.Env = environWithSession(session)
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	return cmd.Run()
}
