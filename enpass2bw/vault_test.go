package enpass2bw

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"

	_ "github.com/mutecomm/go-sqlcipher"
)

// makeTestVault creates a minimal structurally-correct Enpass v6 vault:
// same SQLCipher KDF, item/itemfield/passkeys/attachment/folder tables, and
// field/passkey encryption scheme (AES-256-GCM, key=item.key[:32],
// nonce=item.key[32:44], AAD=hex(uuid without dashes)).
func makeTestVault(t *testing.T) (path, masterPW string) {
	t.Helper()
	dir := t.TempDir()
	path = filepath.Join(dir, "vault.enpassdb")
	masterPW = "test-master-pw-1234"

	const rawKeyHex = "abababababababababababababababababababababababababababababababab"
	prev := rawKeyOverride
	rawKeyOverride = rawKeyHex
	t.Cleanup(func() { rawKeyOverride = prev })

	db, err := sql.Open("sqlite3", sqlcipherDSN(path, rawKeyHex))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	for _, ddl := range []string{
		`CREATE TABLE item (uuid TEXT PRIMARY KEY, title TEXT, key BLOB, deleted INTEGER DEFAULT 0, trashed INTEGER DEFAULT 0, category TEXT, note TEXT DEFAULT '', favorite INTEGER DEFAULT 0)`,
		`CREATE TABLE folder (uuid TEXT PRIMARY KEY, title TEXT, deleted INTEGER DEFAULT 0)`,
		`CREATE TABLE folder_items (item_uuid TEXT, folder_uuid TEXT)`,
		`CREATE TABLE itemfield (item_uuid TEXT, label TEXT, value TEXT, type TEXT, sensitive INTEGER DEFAULT 0, deleted INTEGER DEFAULT 0, orde INTEGER DEFAULT 0)`,
		`CREATE TABLE passkeys (uuid TEXT PRIMARY KEY, item_uuid TEXT, label TEXT DEFAULT '', credential_id TEXT NOT NULL, relying_party_id TEXT NOT NULL, user_handle TEXT NOT NULL, user_display_name TEXT, private_key BLOB NOT NULL, created_at INTEGER DEFAULT 0, trashed INTEGER DEFAULT 0, deleted INTEGER DEFAULT 0)`,
		`CREATE TABLE attachment (uuid TEXT PRIMARY KEY, item_uuid TEXT, name TEXT, size INTEGER DEFAULT 0, password TEXT DEFAULT '', data BLOB, deleted INTEGER DEFAULT 0)`,
	} {
		if _, err := db.Exec(ddl); err != nil {
			t.Fatalf("ddl %q: %v", ddl[:40], err)
		}
	}

	encrypt := func(plain []byte, itemUUID string, itemKey []byte) string {
		block, _ := aes.NewCipher(itemKey[:32])
		gcm, _ := cipher.NewGCM(block)
		ad, _ := hex.DecodeString(strings.ReplaceAll(itemUUID, "-", ""))
		ct := gcm.Seal(nil, itemKey[32:44], plain, ad)
		return hex.EncodeToString(ct)
	}

	db.Exec(`INSERT INTO folder (uuid,title,deleted) VALUES ('fld-1','Work',0)`)

	mkItem := func(uuid, title, user, pass, totp, note, apiKey string, fav int, extraPass string) {
		itemKey := make([]byte, 44)
		rand.Read(itemKey)
		if _, err := db.Exec(`INSERT INTO item (uuid,title,key,deleted,trashed,category,note,favorite) VALUES (?,?,?,0,0,'login',?,?)`,
			uuid, title, itemKey, note, fav); err != nil {
			t.Fatal(err)
		}
		fields := []struct {
			typ, label, val string
			sens            int
		}{
			{"username", "Username", user, 0},
			{"password", "Password", pass, 1},
			{"totp", "TOTP", totp, 1},
			{"url", "Website", "https://" + strings.ToLower(strings.ReplaceAll(title, " ", "")) + ".example.com", 0},
		}
		if extraPass != "" {
			fields = append(fields, struct {
				typ, label, val string
				sens            int
			}{"password", "Backup Password", extraPass, 1})
		}
		if apiKey != "" {
			fields = append(fields, struct {
				typ, label, val string
				sens            int
			}{"text", "API Key", apiKey, 1})
		}
		for ord, f := range fields {
			stored := f.val
			if f.sens == 1 && f.val != "" {
				stored = encrypt([]byte(f.val), uuid, itemKey)
			}
			db.Exec(`INSERT INTO itemfield (item_uuid,label,value,type,sensitive,deleted,orde) VALUES (?,?,?,?,?,0,?)`,
				uuid, f.label, stored, f.typ, f.sens, ord)
		}
	}

	mkItem("11111111-1111-4111-8111-111111111111", "Example", "user@example.com", "hunter2", "JBSWY3DPEHPK3PXP", "my important note", "sk-secret-999", 1, "backup-pw-456")
	mkItem("22222222-2222-4222-8222-222222222222", "Acme Corp", "bob@acme.test", "s3cret!", "", "", "", 0, "")
	db.Exec(`INSERT INTO folder_items (item_uuid,folder_uuid) VALUES ('11111111-1111-4111-8111-111111111111','fld-1')`)

	// Plaintext sensitive=1 fields (real Enpass v6 behavior for non-password fields).
	db.Exec(`INSERT INTO itemfield (item_uuid,label,value,type,sensitive,deleted,orde) VALUES ('22222222-2222-4222-8222-222222222222','PIN','1234','pin',1,0,10)`)
	db.Exec(`INSERT INTO itemfield (item_uuid,label,value,type,sensitive,deleted,orde) VALUES ('22222222-2222-4222-8222-222222222222','Recovery','word1 word2','text',1,0,11)`)

	// Note-only item (no itemfield rows) must NOT be dropped.
	noteKey := make([]byte, 44)
	rand.Read(noteKey)
	db.Exec(`INSERT INTO item (uuid,title,key,deleted,trashed,category,note,favorite) VALUES ('33333333-3333-4333-8333-333333333333','Recovery Note',?,0,0,'note','offline codes',0)`, noteKey)

	// Identity item (type=4) with both mapped native fields and custom extra.
	idKey := make([]byte, 44)
	rand.Read(idKey)
	db.Exec(`INSERT INTO item (uuid,title,key,deleted,trashed,category,note,favorite) VALUES ('44444444-4444-4444-8444-444444444444','Jane Doe',?,0,0,'identity','',0)`, idKey)
	db.Exec(`INSERT INTO itemfield (item_uuid,label,value,type,sensitive,deleted,orde) VALUES ('44444444-4444-4444-8444-444444444444','First Name','Jane','text',0,0,0)`)
	db.Exec(`INSERT INTO itemfield (item_uuid,label,value,type,sensitive,deleted,orde) VALUES ('44444444-4444-4444-8444-444444444444','Email','jane@example.com','email',0,0,1)`)
	db.Exec(`INSERT INTO itemfield (item_uuid,label,value,type,sensitive,deleted,orde) VALUES ('44444444-4444-4444-8444-444444444444','Steuernummer','12/345/67890','text',0,0,2)`)

	priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der, _ := x509.MarshalECPrivateKey(priv)
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der})

	itemKey := make([]byte, 44)
	rand.Read(itemKey)
	db.Exec(`UPDATE item SET key=? WHERE uuid='11111111-1111-4111-8111-111111111111'`, itemKey)
	// Re-encrypt fields on Example with the updated itemKey so everything decrypts consistently.
	db.Exec(`DELETE FROM itemfield WHERE item_uuid='11111111-1111-4111-8111-111111111111'`)
	for ord, f := range []struct {
		typ, label, val string
		sens            int
	}{
		{"username", "Username", "user@example.com", 0},
		{"password", "Password", "hunter2", 1},
		{"password", "Backup Password", "backup-pw-456", 1},
		{"totp", "TOTP", "JBSWY3DPEHPK3PXP", 1},
		{"text", "API Key", "sk-secret-999", 1},
		{"url", "Website", "https://example.example.com", 0},
	} {
		stored := f.val
		if f.sens == 1 {
			stored = encrypt([]byte(f.val), "11111111-1111-4111-8111-111111111111", itemKey)
		}
		db.Exec(`INSERT INTO itemfield (item_uuid,label,value,type,sensitive,deleted,orde) VALUES ('11111111-1111-4111-8111-111111111111',?,?,?,?,0,?)`,
			f.label, stored, f.typ, f.sens, ord)
	}

	block, _ := aes.NewCipher(itemKey[:32])
	gcm, _ := cipher.NewGCM(block)
	ad, _ := hex.DecodeString("11111111111141118111111111111111")
	blob := gcm.Seal(nil, itemKey[32:44], pemBytes, ad)
	db.Exec(`INSERT INTO passkeys (uuid,item_uuid,credential_id,relying_party_id,user_handle,user_display_name,private_key,created_at) VALUES ('pkkk','11111111-1111-4111-8111-111111111111','dGVzdC1jcmVkLWlk','example.com','dXNlcg==','user',?,1700000000)`, blob)

	// Two attachments sharing the SAME filename across different items + a path-traversal name.
	db.Exec(`INSERT INTO attachment (uuid,item_uuid,name,size,password,data,deleted) VALUES ('att1-aaaa','11111111-1111-4111-8111-111111111111','recovery.txt',6,'',?,0)`, []byte("codes-1"))
	db.Exec(`INSERT INTO attachment (uuid,item_uuid,name,size,password,data,deleted) VALUES ('att2-bbbb','22222222-2222-4222-8222-222222222222','recovery.txt',7,'',?,0)`, []byte("codes-2"))
	db.Exec(`INSERT INTO attachment (uuid,item_uuid,name,size,password,data,deleted) VALUES ('att3-cccc','22222222-2222-4222-8222-222222222222','../../evil.txt',4,'',?,0)`, []byte("safe"))

	return path, masterPW
}

func TestDecryptVaultAndAttachments(t *testing.T) {
	vaultPath, pw := makeTestVault(t)
	out := t.TempDir()

	dumpPath, stats, err := DecryptVault(vaultPath, out, pw)
	if err != nil {
		t.Fatalf("DecryptVault: %v", err)
	}
	if stats.Items != 4 || stats.Passkeys != 1 || stats.Attachments != 3 {
		t.Fatalf("stats = %+v, want items=4 passkeys=1 attachments=3", stats)
	}
	raw, _ := os.ReadFile(dumpPath)
	var dump VaultDump
	if err := json.Unmarshal(raw, &dump); err != nil {
		t.Fatal(err)
	}

	// Ensure neither duplicate filename overwrote the other and traversal stayed inside attachments/.
	contents := map[string]bool{}
	for _, a := range dump.Attachments {
		if strings.Contains(a.File, "..") || strings.ContainsAny(a.File, `/\`) {
			t.Fatalf("unsafe attachment filename escaped sanitization: %q", a.File)
		}
		b, err := os.ReadFile(filepath.Join(out, "attachments", a.File))
		if err != nil {
			t.Fatalf("missing extracted file %q: %v", a.File, err)
		}
		contents[string(b)] = true
	}
	for _, want := range []string{"codes-1", "codes-2", "safe"} {
		if !contents[want] {
			t.Errorf("missing attachment payload %q (collision or traversal bug)", want)
		}
	}
	if _, err := os.Stat(filepath.Join(filepath.Dir(out), "evil.txt")); err == nil {
		t.Fatal("path traversal wrote evil.txt outside outDir!")
	}
}

func TestWrongPassword(t *testing.T) {
	path, _ := makeTestVault(t)
	rawKeyOverride = ""
	if _, _, err := DecryptVault(path, t.TempDir(), "whatever"); err == nil {
		t.Fatal("expected unlock failure without raw-key override, got none")
	}
}

func TestConvertPasskeys(t *testing.T) {
	vaultPath, pw := makeTestVault(t)
	out := t.TempDir()
	dumpPath, _, err := DecryptVault(vaultPath, out, pw)
	if err != nil {
		t.Fatal(err)
	}
	res, err := ConvertPasskeysFile(dumpPath)
	if err != nil {
		t.Fatal(err)
	}
	if res.Count != 1 {
		t.Fatalf("converted %d passkeys, want 1", res.Count)
	}
	var creds []*Fido2Credential
	for _, v := range res.ByItem {
		creds = v
	}
	c := creds[0]
	if c.KeyAlgorithm != "ECDSA" {
		t.Errorf("keyAlgorithm = %q, want ECDSA", c.KeyAlgorithm)
	}
	if len(c.CredentialID) <= 4 || c.CredentialID[:4] != "b64." {
		t.Errorf("credentialId = %q, want b64. prefix", c.CredentialID)
	}
	for name, val := range map[string]string{
		"credentialId": strings.TrimPrefix(c.CredentialID, "b64."),
		"keyValue":     c.KeyValue,
		"userHandle":   c.UserHandle,
	} {
		if strings.ContainsAny(val, "+/=") {
			t.Errorf("%s contains non-B64Url characters (+/=), breaks Bitwarden SDK 4.x: %q", name, val)
		}
		if _, err := base64.RawURLEncoding.DecodeString(val); err != nil {
			t.Errorf("%s is not valid unpadded base64url: %v", name, err)
		}
	}
	der, dErr := base64.RawURLEncoding.DecodeString(c.KeyValue)
	if dErr != nil || len(der) < 100 {
		t.Errorf("keyValue not valid PKCS8 b64url (len %d)", len(der))
	}
	if c.RpID != "example.com" {
		t.Errorf("rpId = %q", c.RpID)
	}
}

func TestBitwardenJSON(t *testing.T) {
	path, pw := makeTestVault(t)
	outDir := t.TempDir()
	bwPath := filepath.Join(outDir, "bitwarden.json")
	n, err := BuildBitwardenJSON(path, pw, bwPath)
	if err != nil {
		t.Fatal(err)
	}
	if n != 4 {
		t.Fatalf("want 4 items, got %d", n)
	}
	raw, err := os.ReadFile(bwPath)
	if err != nil {
		t.Fatal(err)
	}
	var doc bitwardenExport
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	if len(doc.Folders) != 1 || doc.Folders[0].Name != "Work" {
		t.Fatalf("folders = %+v, want [Work]", doc.Folders)
	}
	byName := map[string]BitwardenItem{}
	for _, it := range doc.Items {
		byName[it.Name] = it
	}
	ex, ok := byName["Example"]
	if !ok {
		t.Fatal("Example missing")
	}
	if ex.Login == nil {
		t.Fatal("Example has nil login")
	}
	if ex.Login.Password != "hunter2" {
		t.Errorf("Example password = %q, want hunter2", ex.Login.Password)
	}
	if ex.Login.TOTP != "JBSWY3DPEHPK3PXP" {
		t.Errorf("Example TOTP = %q, want JBSWY3DPEHPK3PXP", ex.Login.TOTP)
	}
	if ex.Notes != "my important note" {
		t.Errorf("Example notes = %q", ex.Notes)
	}
	if !ex.Favorite || ex.FolderID != "fld-1" {
		t.Errorf("Example fav=%v folder=%q", ex.Favorite, ex.FolderID)
	}
	if len(ex.Login.URIs) != 1 || ex.Login.URIs[0].URI != "https://example.example.com" {
		t.Errorf("Example URIs = %+v", ex.Login.URIs)
	}
	fields := map[string]string{}
	for _, f := range ex.Fields {
		fields[f.Name] = f.Value
	}
	if fields["API Key"] != "sk-secret-999" {
		t.Errorf("API Key not decrypted: %q", fields["API Key"])
	}
	if fields["Backup Password"] != "backup-pw-456" {
		t.Errorf("duplicate password dropped: %+v", fields)
	}

	acme, ok := byName["Acme Corp"]
	if !ok || acme.Login == nil || acme.Login.TOTP != "" {
		t.Errorf("Acme Corp unexpected: %+v", acme)
	}
	acmeFields := map[string]string{}
	for _, f := range acme.Fields {
		acmeFields[f.Name] = f.Value
	}
	if acmeFields["PIN"] != "1234" || acmeFields["Recovery"] != "word1 word2" {
		t.Errorf("plaintext sensitive=1 fields dropped: %+v", acmeFields)
	}

	note, ok := byName["Recovery Note"]
	if !ok || note.Type != 2 || note.Notes != "offline codes" || note.SecureNote == nil {
		t.Errorf("Recovery Note unexpected: %+v", note)
	}
	ident, ok := byName["Jane Doe"]
	if !ok || ident.Type != 4 || ident.Identity == nil || ident.Identity.FirstName != "Jane" || ident.Identity.Email != "jane@example.com" {
		t.Errorf("Jane Doe identity unexpected: %+v", ident)
	}
	if len(ident.Fields) != 1 || ident.Fields[0].Name != "Steuernummer" {
		t.Errorf("Jane Doe extra field dropped: %+v", ident.Fields)
	}
}

func TestMatchCipherSafety(t *testing.T) {
	items := []map[string]any{
		{"id": "1", "name": "Com"},
		{"id": "2", "name": "Duplicate"},
		{"id": "3", "name": "Duplicate"},
		{"id": "4", "name": "GitHub"},
	}
	byTitle := indexCiphersByTitle(items)

	// Must NOT match generic TLD "com" from rpId "example.com"!
	if _, status := matchCipher(byTitle, "Unrelated", "example.com"); status != "no-cipher" {
		t.Errorf("matched generic TLD! status=%q", status)
	}
	// Must flag duplicate titles as ambiguous instead of silently picking one.
	if _, status := matchCipher(byTitle, "Duplicate", "dup.example.com"); status != "ambiguous" {
		t.Errorf("expected ambiguous, got %q", status)
	}
	// Must match unique domain label >= 4 chars cleanly.
	c, status := matchCipher(byTitle, "GitHub Passkey", "github.com")
	if status != "ok" || c["id"] != "4" {
		t.Errorf("expected GitHub match, got status=%q cipher=%+v", status, c)
	}
}
