// Command named-record creates, submits and looks up named records (see
// pkg/crypto/named_tree.go and pkg/named).
//
//	named-record keygen -out switch.key
//	    a registration authority's key; prints the public key for the
//	    server's authorities file
//	named-record sign -key switch.key -authority switch -type realm -name ethz.ch -payload ethz.json -days 365 > ethz.record.json
//	    signs a payload as the authority
//	named-record submit -address http://localhost:1234 -insertion-key ... ethz.record.json [more.json ...]
//	    adds records for the next release (then run cmd/release)
//	named-record get -address http://localhost:1234 -type realm -name ethz.ch [-public-key base64]
//	    looks up a name and verifies the answer as a client would
package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"geopki/pkg/comm"
	"geopki/pkg/crypto"
	"geopki/pkg/named"

	"google.golang.org/protobuf/proto"
)

func main() {
	if len(os.Args) < 2 {
		fail("usage: named-record keygen|sign|submit|get [flags]")
	}
	args := os.Args[2:]
	switch os.Args[1] {
	case "keygen":
		keygen(args)
	case "sign":
		sign(args)
	case "submit":
		submit(args)
	case "get":
		get(args)
	default:
		fail("unknown command %q", os.Args[1])
	}
}

func fail(format string, a ...any) {
	fmt.Fprintf(os.Stderr, format+"\n", a...)
	os.Exit(1)
}

// writes a new ECDSA P-256 key (base64 DER, as the server's PRIVATE_KEY) and
// prints its public key (base64 DER SubjectPublicKeyInfo)
func keygen(args []string) {
	fs := flag.NewFlagSet("keygen", flag.ExitOnError)
	out := fs.String("out", "", "file for the private key")
	fs.Parse(args)
	if *out == "" {
		fail("-out is required")
	}

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		fail("%v", err)
	}
	der, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		fail("%v", err)
	}
	if err := os.WriteFile(*out, []byte(base64.StdEncoding.EncodeToString(der)+"\n"), 0o600); err != nil {
		fail("%v", err)
	}
	public, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		fail("%v", err)
	}
	fmt.Println(base64.StdEncoding.EncodeToString(public))
}

func readPrivateKey(path string) *ecdsa.PrivateKey {
	raw, err := os.ReadFile(path)
	if err != nil {
		fail("%v", err)
	}
	der, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(raw)))
	if err != nil {
		fail("%s: not base64: %v", path, err)
	}
	key, err := x509.ParseECPrivateKey(der)
	if err != nil {
		fail("%s: %v", path, err)
	}
	return key
}

// signs a payload as an authority and prints the record
func sign(args []string) {
	fs := flag.NewFlagSet("sign", flag.ExitOnError)
	keyPath := fs.String("key", "", "the authority's private key (from keygen)")
	authority := fs.String("authority", "", "the authority's id, as in the server's authorities file")
	recordType := fs.String("type", "", "record type, e.g. realm")
	name := fs.String("name", "", "the name, e.g. ethz.ch")
	payloadPath := fs.String("payload", "", "JSON file with the payload")
	days := fs.Int("days", 365, "validity in days from now")
	fs.Parse(args)
	if *keyPath == "" || *authority == "" || *recordType == "" || *name == "" || *payloadPath == "" {
		fail("-key, -authority, -type, -name and -payload are required")
	}

	payload, err := os.ReadFile(*payloadPath)
	if err != nil {
		fail("%v", err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	record := &crypto.NamedRecord{
		Version:        crypto.NamedRecordVersion,
		Type:           *recordType,
		Name:           *name,
		Authority:      *authority,
		NotValidBefore: now.Format(time.RFC3339),
		NotValidAfter:  now.AddDate(0, 0, *days).Format(time.RFC3339),
		Payload:        payload,
	}
	if err := record.Sign(readPrivateKey(*keyPath)); err != nil {
		fail("%v", err)
	}
	if err := record.CheckStructure(); err != nil {
		fail("%v", err)
	}
	fmt.Println(string(record.Marshaled))
}

// posts records (one per file, or a JSON array per file) to /v1/named
func submit(args []string) {
	fs := flag.NewFlagSet("submit", flag.ExitOnError)
	address := fs.String("address", "http://localhost:1234", "map server")
	insertionKey := fs.String("insertion-key", os.Getenv("CERT_INSERT_KEY"), "the insertion key (default: $CERT_INSERT_KEY)")
	fs.Parse(args)
	if *insertionKey == "" || fs.NArg() == 0 {
		fail("usage: named-record submit -insertion-key ... file.json [...]")
	}

	var records []json.RawMessage
	for _, path := range fs.Args() {
		raw, err := os.ReadFile(path)
		if err != nil {
			fail("%v", err)
		}
		raw = bytes.TrimSpace(raw)
		if len(raw) > 0 && raw[0] == '[' {
			var many []json.RawMessage
			if err := json.Unmarshal(raw, &many); err != nil {
				fail("%s: %v", path, err)
			}
			records = append(records, many...)
		} else {
			records = append(records, raw)
		}
	}
	// the records keep their bytes: encoding/json keeps a RawMessage as it is
	// apart from compacting it, and signed records are compact already
	body, err := json.Marshal(records)
	if err != nil {
		fail("%v", err)
	}

	response, err := http.Post(*address+"/v1/named?key="+url.QueryEscape(*insertionKey), "application/json", bytes.NewReader(body))
	if err != nil {
		fail("%v", err)
	}
	defer response.Body.Close()
	answer, _ := io.ReadAll(response.Body)
	if response.StatusCode != http.StatusOK {
		fail("server replied %d: %s", response.StatusCode, answer)
	}
	fmt.Printf("%s\nThe records are pending until the next release.\n", answer)
}

// looks up a name and verifies the answer
func get(args []string) {
	fs := flag.NewFlagSet("get", flag.ExitOnError)
	address := fs.String("address", "http://localhost:1234", "map server")
	recordType := fs.String("type", "realm", "record type")
	name := fs.String("name", "", "the name")
	publicKeyB64 := fs.String("public-key", "", "the map server's public key (base64 DER); fetched from the server if empty (trust on first use)")
	fs.Parse(args)
	if *name == "" {
		fail("-name is required")
	}

	var publicKey *ecdsa.PublicKey
	var err error
	if *publicKeyB64 != "" {
		publicKey, err = named.ParsePublicKey(*publicKeyB64)
	} else {
		var der []byte
		der, err = fetch(*address + "/v1/public-key")
		if err == nil {
			publicKey, err = named.ParsePublicKey(base64.StdEncoding.EncodeToString(der))
		}
	}
	if err != nil {
		fail("public key: %v", err)
	}

	raw, err := fetch(*address + "/v1/named/" + url.PathEscape(*recordType) + "/" + url.PathEscape(*name))
	if err != nil {
		fail("%v", err)
	}
	response := new(comm.NamedResponse)
	if err := proto.Unmarshal(raw, response); err != nil {
		fail("%v", err)
	}

	records, smh, err := crypto.VerifyNamedResponse(response, *recordType, *name, publicKey)
	if err != nil {
		fail("INVALID: %v", err)
	}
	if err := crypto.EnsureNamedConsistency(response, publicKey); err != nil {
		fail("INVALID: map head not in the consistency log: %v", err)
	}

	fmt.Printf("verified against map head %x (version %d), answer %d bytes, proof %d siblings\n",
		smh.NamedRootHash[:8], smh.Version, len(raw), len(response.GetProof().GetSiblings()))
	if len(records) == 0 {
		fmt.Printf("no %s record for %q (proof of absence)\n", *recordType, *name)
		return
	}
	for _, record := range records {
		valid := "valid now"
		if !record.ValidAt(time.Now()) {
			valid = "NOT valid now"
		}
		fmt.Printf("\n%s %q by %s, until %s (%s):\n%s\n", record.Type, record.Name, record.Authority, record.NotValidAfter, valid, record.Payload)
	}
}

func fetch(address string) ([]byte, error) {
	response, err := http.Get(address)
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	body, err := io.ReadAll(response.Body)
	if err != nil {
		return nil, err
	}
	if response.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s: %d %s", address, response.StatusCode, body)
	}
	return body, nil
}
