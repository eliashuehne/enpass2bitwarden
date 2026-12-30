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
	Card       *BwCard         `json:"card,omitempty"`
	Identity   *BwIdentity     `json:"identity,omitempty"`
	Fields     []BwField       `json:"fields,omitempty"`
}

// BwIdentity holds personal identity fields for type-4 items.
type BwIdentity struct {
	Title          string `json:"title,omitempty"`
	FirstName      string `json:"firstName,omitempty"`
	MiddleName     string `json:"middleName,omitempty"`
	LastName       string `json:"lastName,omitempty"`
	Address1       string `json:"address1,omitempty"`
	Address2       string `json:"address2,omitempty"`
	City           string `json:"city,omitempty"`
	State          string `json:"state,omitempty"`
	PostalCode     string `json:"postalCode,omitempty"`
	Country        string `json:"country,omitempty"`
	Company        string `json:"company,omitempty"`
	Email          string `json:"email,omitempty"`
	Phone          string `json:"phone,omitempty"`
	SSN            string `json:"ssn,omitempty"`
	Username       string `json:"username,omitempty"`
	PassportNumber string `json:"passportNumber,omitempty"`
	LicenseNumber  string `json:"licenseNumber,omitempty"`
}

// BwSecureNote marks type-2 secure note items.
type BwSecureNote struct {
	Type int `json:"type"`
}

// BwCard holds credit/debit card details for type-3 items.
type BwCard struct {
	CardholderName string `json:"cardholderName,omitempty"`
	Brand          string `json:"brand,omitempty"`
	Number         string `json:"number,omitempty"`
	ExpMonth       string `json:"expMonth,omitempty"`
	ExpYear        string `json:"expYear,omitempty"`
	Code           string `json:"code,omitempty"`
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
// into the Bitwarden JSON import format, decrypting AES-GCM fields, preserving
// plaintext sensitive fields (PINs/CVCs/recovery codes/private keys), notes,
// folders, favorites, URIs, email-as-username fallback, credit cards, and
// duplicate fields.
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

	// Load folders (Enpass v6 uses `folder_items`; older schemas may use `itemfolder`).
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
	for _, tbl := range []string{"folder_items", "itemfolder"} {
		ifrows, iferr := db.Query(`SELECT item_uuid, folder_uuid FROM ` + tbl)
		if iferr != nil {
			continue
		}
		for ifrows.Next() {
			var iu, fu string
			if ifrows.Scan(&iu, &fu) == nil && itemFolder[iu] == "" {
				itemFolder[iu] = fu
			}
		}
		ifrows.Close()
		if len(itemFolder) > 0 {
			break
		}
	}

	// Load item metadata gracefully across schema variants.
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

	type acc struct {
		item        BitwardenItem
		category    string
		urls        []string
		user        string
		firstEmail  string
		emailLabel  string
		emailIsUsed bool
		pass        string
		totp        string
		card        BwCard
		hasCard     bool
		identity    BwIdentity
		hasIdentity bool
		userDup     int
		passDup     int
		totpDup     int
		hasCreds    bool
	}
	items := map[string]*acc{}
	ensureAcc := func(iu string, m itemMeta) *acc {
		a := items[iu]
		if a == nil {
			itemType := 1
			switch strings.ToLower(m.category) {
			case "note":
				itemType = 2
			case "creditcard":
				itemType = 3
			case "identity":
				itemType = 4
			}
			a = &acc{
				category: strings.ToLower(m.category),
				item: BitwardenItem{
					Type:     itemType,
					FolderID: itemFolder[iu],
					Name:     strings.TrimSpace(m.title),
					Notes:    m.note,
					Favorite: m.favorite,
				},
			}
			items[iu] = a
		}
		return a
	}

	// Pre-populate note-only items so items with zero itemfield rows aren't dropped.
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
				Warn("could not decrypt field %q (%s) on %q, skipping", label, typ, m.title)
			}
			continue
		}
		if pt == "" {
			continue
		}

		// Handle identity native fields on identity items (extras fall through to custom fields).
		if a.category == "identity" {
			a.hasIdentity = true
			if assignIdentityField(&a.identity, typ, label, pt) {
				continue
			}
		}

		// Handle credit card native fields on creditcard items.
		if a.category == "creditcard" {
			switch typ {
			case "ccName":
				if a.card.CardholderName == "" {
					a.card.CardholderName = pt
					a.hasCard = true
					continue
				}
			case "ccNumber":
				if a.card.Number == "" {
					a.card.Number = pt
					a.hasCard = true
					continue
				}
			case "ccType":
				if a.card.Brand == "" {
					a.card.Brand = pt
					a.hasCard = true
					continue
				}
			case "ccCvc":
				if a.card.Code == "" {
					a.card.Code = pt
					a.hasCard = true
					continue
				}
			case "ccExpiry":
				mm, yy := parseCardExpiry(pt)
				if mm != "" || yy != "" {
					a.card.ExpMonth, a.card.ExpYear = mm, yy
					a.hasCard = true
					continue
				}
			}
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
		case "email":
			if a.firstEmail == "" && a.category != "creditcard" {
				a.firstEmail = pt
				a.emailLabel = label
			} else {
				name := label
				if name == "" {
					name = "Email"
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
		case ".Android#":
			pkg := strings.TrimSpace(pt)
			if i := strings.LastIndex(pkg, "@"); i >= 0 && (strings.HasPrefix(pkg, "android://") || strings.HasPrefix(pkg, "androidapp://")) {
				pkg = pkg[i+1:]
			}
			pkg = strings.TrimPrefix(strings.TrimPrefix(pkg, "androidapp://"), "android://")
			if pkg != "" && !strings.ContainsAny(pkg, " \t") && strings.Contains(pkg, ".") {
				a.urls = append(a.urls, "androidapp://"+pkg)
			} else {
				name := strings.TrimSpace(label)
				if name == "" {
					name = "Android App"
				}
				a.item.Fields = append(a.item.Fields, BwField{Type: 0, Name: name, Value: pt})
			}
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
		// Promote first email to login.username if no explicit username was present.
		if a.firstEmail != "" {
			if a.hasCreds && a.user == "" {
				a.user = a.firstEmail
				a.emailIsUsed = true
			} else if !a.emailIsUsed {
				name := a.emailLabel
				if name == "" {
					name = "Email"
				}
				a.item.Fields = append(a.item.Fields, BwField{Type: 0, Name: name, Value: a.firstEmail})
			}
		}

		if a.hasCard && a.category == "creditcard" {
			a.item.Type = 3
			c := a.card
			a.item.Card = &c
		} else if a.hasIdentity && a.category == "identity" {
			a.item.Type = 4
			id := a.identity
			if id.Email == "" && a.firstEmail != "" {
				id.Email = a.firstEmail
				a.emailIsUsed = true
			}
			a.item.Identity = &id
		} else if a.hasCreds {
			a.item.Type = 1
			var uris []BitwardenURI
			for _, u := range dedupe(a.urls) {
				uris = append(uris, BitwardenURI{URI: u})
			}
			a.item.Login = &BitwardenLogin{
				URIs:     uris,
				Username: strings.TrimSpace(a.user),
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

// assignIdentityField maps labeled Enpass identity fields into Bitwarden's
// native type-4 Identity object. Unmapped fields return false so callers keep
// them as custom fields (zero data loss).
func assignIdentityField(id *BwIdentity, typ, label, val string) bool {
	if typ == "email" && id.Email == "" {
		id.Email = val
		return true
	}
	if typ == "phone" && id.Phone == "" {
		id.Phone = val
		return true
	}
	key := strings.ToLower(strings.TrimSpace(label))
	switch key {
	case "first name", "firstname", "vorname":
		if id.FirstName == "" { id.FirstName = val; return true }
	case "middle name", "middlename":
		if id.MiddleName == "" { id.MiddleName = val; return true }
	case "last name", "lastname", "nachname":
		if id.LastName == "" { id.LastName = val; return true }
	case "street", "address", "address 1", "strasse", "straße":
		if id.Address1 == "" { id.Address1 = val; return true }
	case "address 2":
		if id.Address2 == "" { id.Address2 = val; return true }
	case "city", "stadt", "ort":
		if id.City == "" { id.City = val; return true }
	case "state", "province", "bundesland":
		if id.State == "" { id.State = val; return true }
	case "zip", "postal code", "zip code", "plz":
		if id.PostalCode == "" { id.PostalCode = val; return true }
	case "country", "land":
		if id.Country == "" { id.Country = val; return true }
	case "company", "organization", "firma":
		if id.Company == "" { id.Company = val; return true }
	case "email", "e-mail":
		if id.Email == "" { id.Email = val; return true }
	case "phone", "telephone", "telefon":
		if id.Phone == "" { id.Phone = val; return true }
	case "ssn", "social security number":
		if id.SSN == "" { id.SSN = val; return true }
	case "passport", "passport number":
		if id.PassportNumber == "" { id.PassportNumber = val; return true }
	}
	return false
}

// parseCardExpiry normalizes Enpass expiry strings (e.g. "04/28", "04/2028", "2028-04").
func parseCardExpiry(s string) (month, year string) {
	s = strings.TrimSpace(s)
	if parts := strings.Split(s, "/"); len(parts) == 2 {
		m, y := strings.TrimSpace(parts[0]), strings.TrimSpace(parts[1])
		if len(y) == 2 {
			y = "20" + y
		}
		return m, y
	}
	if parts := strings.Split(s, "-"); len(parts) == 2 {
		a, b := strings.TrimSpace(parts[0]), strings.TrimSpace(parts[1])
		if len(a) == 4 {
			return b, a
		}
		if len(b) == 2 {
			b = "20" + b
		}
		return a, b
	}
	return "", ""
}

// decodeFieldValue handles Enpass v6's actual storage format:
//   - `password` fields are always AES-256-GCM encrypted hex blobs.
//   - Other `sensitive=1` fields (PIN, CVC, recovery phrases, private keys, TOTP)
//     are typically stored in plaintext inside the SQLCipher DB, though some
//     versions may GCM-encrypt them. We try GCM first; if it decrypts cleanly,
//     return the plaintext. Otherwise, for `password` fail hard (never emit
//     ciphertext), and for non-password fields keep the plaintext value.
func decodeFieldValue(typ string, val, itemKey []byte, uuid string, sensitive bool) (string, bool) {
	if len(val) == 0 {
		return "", true
	}
	s := string(val)
	if !sensitive {
		return s, true
	}
	trimmed := strings.TrimSpace(s)
	if raw, derr := hex.DecodeString(trimmed); derr == nil && len(raw) >= 16 && len(itemKey) >= 44 {
		if pt, ok := decryptGCM(raw, itemKey, uuid); ok {
			return pt, true
		}
		// Never leak undecryptable password or obvious hex ciphertext.
		if typ == "password" || typ == "totp" {
			return "", false
		}
	}
	if typ == "password" {
		return "", false
	}
	return s, true
}

func isSensitiveFieldType(t string) bool {
	switch t {
	case "password", "totp", "pin", "ccCvc", "ccPin":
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
