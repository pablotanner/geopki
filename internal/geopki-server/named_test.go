package server

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"

	"geopki/pkg/comm"
	"geopki/pkg/crypto"
	"geopki/pkg/database"
	"geopki/pkg/named"

	"github.com/valyala/fasthttp"
	"google.golang.org/protobuf/proto"
)

var testNow = time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)

func generateKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

// an environment with SWITCH accredited for eduroam realms under .ch
func namedTestEnv(t *testing.T) (*EndpointHandlerEnv, *ecdsa.PrivateKey) {
	t.Helper()
	switchKey := generateKey(t)
	der, _ := x509.MarshalPKIXPublicKey(&switchKey.PublicKey)
	authorities, err := named.ParseAuthorities([]byte(`[{"id":"switch","public_key":"` +
		base64.StdEncoding.EncodeToString(der) +
		`","scopes":{"realm":{"federation":"eduroam","realm_suffixes":["ch"]}}}]`))
	if err != nil {
		t.Fatal(err)
	}
	return &EndpointHandlerEnv{PrivateKey: generateKey(t), Authorities: authorities}, switchKey
}

func ethzPayload(t *testing.T, realm, federation string) json.RawMessage {
	t.Helper()
	raw, err := os.ReadFile("../../pkg/extension/wifi/testdata/realm-ethz.json")
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	json.Unmarshal(raw, &m)
	m["realm"], m["federation"] = realm, federation
	out, _ := json.Marshal(m)
	return out
}

func signRealm(t *testing.T, key *ecdsa.PrivateKey, realm, federation string) []byte {
	t.Helper()
	record := &crypto.NamedRecord{
		Version:       crypto.NamedRecordVersion,
		Type:          "realm",
		Name:          realm,
		Authority:     "switch",
		NotValidAfter: "2028-01-01T00:00:00Z",
		Payload:       ethzPayload(t, realm, federation),
	}
	if err := record.Sign(key); err != nil {
		t.Fatal(err)
	}
	return record.Marshaled
}

func TestParseNamedRecords(t *testing.T) {
	env, switchKey := namedTestEnv(t)
	ethz := signRealm(t, switchKey, "ethz.ch", "eduroam")
	uzh := signRealm(t, switchKey, "uzh.ch", "eduroam")

	pending, err := env.parseNamedRecords([]byte("["+string(ethz)+",\n"+string(uzh)+"]"), testNow)
	if err != nil {
		t.Fatal(err)
	}
	if len(pending) != 2 || pending[0].Name != "ethz.ch" || pending[0].Slot != "eduroam" || pending[0].Authority != "switch" {
		t.Fatalf("unexpected: %+v", pending[0])
	}
	if string(pending[0].Record) != string(ethz) {
		t.Error("the stored record differs from the submitted one")
	}
	if !pending[0].NotValidAfter.Equal(time.Date(2028, 1, 1, 0, 0, 0, 0, time.UTC)) {
		t.Errorf("not_valid_after %v", pending[0].NotValidAfter)
	}

	// one bad record refuses the whole batch
	foreign := signRealm(t, switchKey, "tum.de", "eduroam")
	forged := signRealm(t, generateKey(t), "ethz.ch", "eduroam")
	for name, body := range map[string]string{
		"outside the scope": "[" + string(ethz) + "," + string(foreign) + "]",
		"forged":            "[" + string(forged) + "]",
		"not an array":      string(ethz),
	} {
		if _, err := env.parseNamedRecords([]byte(body), testNow); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// GET /v1/named/<type>/<name> through the handler, verified as a client would
func TestGetNamed(t *testing.T) {
	env, switchKey := namedTestEnv(t)
	ethz := signRealm(t, switchKey, "ethz.ch", "eduroam")
	ethzGovroam := signRealm(t, switchKey, "ethz.ch", "govroam")
	snapshot, err := BuildNamedSnapshot([]database.ReleasedNamedRecord{
		{Type: "realm", Name: "ethz.ch", Record: ethz},
		{Type: "realm", Name: "ethz.ch", Record: ethzGovroam},
		{Type: "realm", Name: "uzh.ch", Record: signRealm(t, switchKey, "uzh.ch", "eduroam")},
	})
	if err != nil {
		t.Fatal(err)
	}
	if snapshot.Tree.Size() != 2 {
		t.Fatalf("tree has %d names", snapshot.Tree.Size())
	}
	env.Named = snapshot

	smh := &crypto.SignedMapHead{MapHead: crypto.MapHead{
		Version: crypto.MapHeadVersion, RootHash: crypto.DEFAULT_HASH, NamedRootHash: snapshot.Tree.Root(), Timestamp: 1,
	}}
	if err := smh.Sign(env.PrivateKey); err != nil {
		t.Fatal(err)
	}
	env.CurrentSignedMapHead = smh.Proto()

	get := func(path string) (int, *comm.NamedResponse) {
		ctx := new(fasthttp.RequestCtx)
		ctx.Request.SetRequestURI(path)
		ctx.Request.Header.SetMethod("GET")
		env.getNamed(ctx)
		response := new(comm.NamedResponse)
		if ctx.Response.StatusCode() == fasthttp.StatusOK {
			if err := proto.Unmarshal(ctx.Response.Body(), response); err != nil {
				t.Fatal(err)
			}
		}
		return ctx.Response.StatusCode(), response
	}

	status, response := get("/v1/named/realm/ethz.ch")
	if status != fasthttp.StatusOK {
		t.Fatalf("status %d", status)
	}
	records, _, err := crypto.VerifyNamedResponse(response, "realm", "ethz.ch", &env.PrivateKey.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	if len(records) != 2 {
		t.Fatalf("%d records, want one per federation", len(records))
	}

	_, response = get("/v1/named/realm/epfl.ch")
	if records, _, err := crypto.VerifyNamedResponse(response, "realm", "epfl.ch", &env.PrivateKey.PublicKey); err != nil || len(records) != 0 {
		t.Fatalf("absence: %d records, %v", len(records), err)
	}

	for _, path := range []string{"/v1/named/realm", "/v1/named/realm/", "/v1/named//ethz.ch", "/v1/named/" + strings.Repeat("a", 256) + "/x"} {
		if status, _ := get(path); status != fasthttp.StatusBadRequest {
			t.Errorf("%s: status %d", path, status)
		}
	}
}
