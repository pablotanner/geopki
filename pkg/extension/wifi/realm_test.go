package wifi

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"geopki/pkg/crypto"
	"geopki/pkg/named"
)

var now = time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)

// ETH's eduroam realm, from its eduroam CAT profile
func ethzPayload(t *testing.T) json.RawMessage {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", "realm-ethz.json"))
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// replaces a JSON field of the payload
func withField(t *testing.T, payload json.RawMessage, field string, value any) json.RawMessage {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(payload, &m); err != nil {
		t.Fatal(err)
	}
	if value == nil {
		delete(m, field)
	} else {
		m[field] = value
	}
	out, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func newAuthority(t *testing.T, id, scopes string) (*ecdsa.PrivateKey, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	config := `{"id":"` + id + `","public_key":"` + base64.StdEncoding.EncodeToString(der) + `","scopes":` + scopes + `}`
	return key, config
}

type authorities struct {
	switchKey, gecko *ecdsa.PrivateKey
	all              named.Authorities
}

// SWITCH for eduroam realms under .ch and .li; a stand-in for GECKO's own
// authority (DNS challenge) for realms outside any federation
func testAuthorities(t *testing.T) authorities {
	t.Helper()
	switchKey, switchConfig := newAuthority(t, "switch", `{"realm":{"federation":"eduroam","realm_suffixes":["ch","li"]}}`)
	gecko, geckoConfig := newAuthority(t, "gecko-dns", `{"realm":{"federation":"closed","realm_suffixes":["."]}}`)
	all, err := named.ParseAuthorities([]byte("[" + switchConfig + "," + geckoConfig + "]"))
	if err != nil {
		t.Fatal(err)
	}
	return authorities{switchKey, gecko, all}
}

func realmRecord(t *testing.T, key *ecdsa.PrivateKey, authority, name string, payload json.RawMessage) *crypto.NamedRecord {
	t.Helper()
	record := &crypto.NamedRecord{
		Version:       crypto.NamedRecordVersion,
		Type:          RealmType,
		Name:          name,
		Authority:     authority,
		NotValidAfter: "2028-01-01T00:00:00Z",
		Payload:       payload,
	}
	if err := record.Sign(key); err != nil {
		t.Fatal(err)
	}
	// as the server receives it
	parsed, err := crypto.UnmarshalNamedRecord(record.Marshaled)
	if err != nil {
		t.Fatal(err)
	}
	return parsed
}

func TestRealmTestdataIsValid(t *testing.T) {
	realm, err := ParseRealm(ethzPayload(t))
	if err != nil {
		t.Fatal(err)
	}
	if realm.Realm != "ethz.ch" || realm.Federation != "eduroam" || len(realm.Servers[0].CACertificates) != 2 {
		t.Errorf("unexpected content: %+v", realm)
	}
}

func TestRealmRecordAccepted(t *testing.T) {
	a := testAuthorities(t)
	record := realmRecord(t, a.switchKey, "switch", "ethz.ch", ethzPayload(t))
	slot, err := a.all.Check(record, now)
	if err != nil {
		t.Fatal(err)
	}
	if slot != "eduroam" {
		t.Errorf("slot %q, want the federation", slot)
	}

	closed := withField(t, withField(t, ethzPayload(t), "realm", "corp.example"), "federation", "closed")
	if _, err := a.all.Check(realmRecord(t, a.gecko, "gecko-dns", "corp.example", closed), now); err != nil {
		t.Errorf("an authority for every realm: %v", err)
	}
}

func TestRealmRecordRejected(t *testing.T) {
	a := testAuthorities(t)
	payload := ethzPayload(t)
	server := func(field string, value any) json.RawMessage {
		var m map[string]any
		json.Unmarshal(payload, &m)
		servers := m["servers"].([]any)
		servers[0].(map[string]any)[field] = value
		out, _ := json.Marshal(m)
		return out
	}

	cases := map[string]struct {
		record *crypto.NamedRecord
		want   string
	}{
		"name is not the payload's realm": {
			realmRecord(t, a.switchKey, "switch", "uzh.ch", payload), "payload is for realm"},
		"realm outside the authority's suffixes": {
			realmRecord(t, a.switchKey, "switch", "tum.de", withField(t, payload, "realm", "tum.de")), "not accredited for this realm"},
		"suffix matches only on a label boundary": {
			realmRecord(t, a.switchKey, "switch", "x.evilch", withField(t, payload, "realm", "x.evilch")), "not accredited for this realm"},
		"other federation": {
			realmRecord(t, a.switchKey, "switch", "ethz.ch", withField(t, payload, "federation", "govroam")), `not "govroam"`},
		"unknown authority": {
			realmRecord(t, a.switchKey, "dfn", "ethz.ch", payload), "unknown authority"},
		"signed by another key": {
			realmRecord(t, a.gecko, "switch", "ethz.ch", payload), "signature"},
		"upper-case realm": {
			realmRecord(t, a.switchKey, "switch", "ETHZ.ch", withField(t, payload, "realm", "ETHZ.ch")), "lower-case DNS name"},
		"no CA certificates": {
			realmRecord(t, a.switchKey, "switch", "ethz.ch", server("ca_certificates", []string{})), "ca_certificates is empty"},
		"no server names": {
			realmRecord(t, a.switchKey, "switch", "ethz.ch", server("names", []string{})), "names is empty"},
		"no EAP method": {
			realmRecord(t, a.switchKey, "switch", "ethz.ch", withField(t, payload, "eap_methods", []any{})), "eap_methods is empty"},
		"unknown payload field": {
			realmRecord(t, a.switchKey, "switch", "ethz.ch", withField(t, payload, "extra", true)), "unknown field"},
		"wrong payload version": {
			realmRecord(t, a.switchKey, "switch", "ethz.ch", withField(t, payload, "version", 2)), "unsupported version"},
	}

	unknownType := realmRecord(t, a.switchKey, "switch", "ethz.ch", payload)
	unknownType.Type = "portal-provider"
	cases["unknown type"] = struct {
		record *crypto.NamedRecord
		want   string
	}{unknownType, "unknown type"}

	expired := realmRecord(t, a.switchKey, "switch", "ethz.ch", payload)
	cases["expired"] = struct {
		record *crypto.NamedRecord
		want   string
	}{expired, "expired"}

	for name, c := range cases {
		at := now
		if name == "expired" {
			at = time.Date(2029, 1, 1, 0, 0, 0, 0, time.UTC)
		}
		_, err := a.all.Check(c.record, at)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: want error containing %q, got %v", name, c.want, err)
		}
	}
}

func TestParseAuthoritiesRejects(t *testing.T) {
	_, valid := newAuthority(t, "switch", `{"realm":{"federation":"eduroam","realm_suffixes":["ch"]}}`)
	cases := map[string]struct{ config, want string }{
		"twice":           {"[" + valid + "," + valid + "]", "appears twice"},
		"unknown type":    {"[" + strings.Replace(valid, `"realm":`, `"brand":`, 1) + "]", "unknown type"},
		"no federation":   {"[" + strings.Replace(valid, `"federation":"eduroam",`, ``, 1) + "]", "federation is missing"},
		"no suffixes":     {"[" + strings.Replace(valid, `["ch"]`, `[]`, 1) + "]", "realm_suffixes is empty"},
		"bad suffix":      {"[" + strings.Replace(valid, `["ch"]`, `["*.ch"]`, 1) + "]", "not a lower-case DNS name"},
		"no scopes":       {"[" + strings.Replace(valid, `{"realm":{"federation":"eduroam","realm_suffixes":["ch"]}}`, `{}`, 1) + "]", "scopes is empty"},
		"bad key":         {`[{"id":"x","public_key":"AAAA","scopes":{}}]`, "public_key"},
		"duplicate field": {"[" + strings.Replace(valid, `"id":"switch"`, `"id":"switch","id":"dfn"`, 1) + "]", "duplicate key"},
	}
	for name, c := range cases {
		_, err := named.ParseAuthorities([]byte(c.config))
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: want error containing %q, got %v", name, c.want, err)
		}
	}
}
