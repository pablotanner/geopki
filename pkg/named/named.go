// Package named decides which named records the map server accepts.
//
// Named records (crypto.NamedRecord) are statements about a name, looked up
// by (type, name) in the named tree rather than by location. Anyone may read
// them, so who may write them matters.
// Ex 1: A record of type "realm" for name "ethz.ch" could hold the home realm's RADIUS servers, which helps visitors pin them.
// Ex 2: A record of type "brand" for name "starbucks.com" could hold display name, website, logo, etc. for the brand,
// so every shop's GeoCert can point to a single brand record instead of repeating it.
//
// The map server therefore accepts a record only if
//   - its type is registered here (by the package that defines its payload,
//     e.g. extension/wifi for "realm"), and the payload passes the type's check;
//   - it is signed by a registration authority accredited for that type, and
//     the record lies within the authority's scope for it (e.g. SWITCH: realms
//     under .ch in the eduroam federation).

package named

import (
	"crypto/ecdsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"sync"
	"time"

	"geopki/pkg/crypto"
)

// Type is a kind of named record.
type Type struct {
	// Check validates the payload of a record for name, signed by an authority
	// with the given scope for this type, and returns the record's slot.
	Check func(name string, payload json.RawMessage, scope json.RawMessage) (slot string, err error)
	// CheckScope validates an authority's scope for this type, when the
	// authorities are loaded
	CheckScope func(scope json.RawMessage) error
}

var (
	typesLock sync.RWMutex
	types     = map[string]Type{}
)

// Register adds a record type.
// Meant to be called from the init function of the package that defines it.
func Register(name string, t Type) {
	typesLock.Lock()
	defer typesLock.Unlock()

	if _, exists := types[name]; exists {
		panic(fmt.Sprintf("named record type %q registered twice", name))
	}
	if name == "" || len(name) > 255 {
		panic(fmt.Sprintf("named record type %q must have 1 to 255 bytes", name))
	}
	types[name] = t
}

// Returns the names of the registered type (sorted).
func Registered() []string {
	typesLock.RLock()
	defer typesLock.RUnlock()

	names := make([]string, 0, len(types))
	for name := range types {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

func lookup(name string) (Type, bool) {
	typesLock.RLock()
	defer typesLock.RUnlock()
	t, ok := types[name]
	return t, ok
}

// Authority is an accredited registration authority.
type Authority struct {
	ID        string
	PublicKey *ecdsa.PublicKey
	// per type: the authority's scope, in the type's format
	Scopes map[string]json.RawMessage
}

// The accredited authorities by id
type Authorities map[string]*Authority

// the configuration file: a JSON array of authorities
type authorityConfig struct {
	ID string `json:"id"`
	// base64 DER SubjectPublicKeyInfo of an ECDSA P-256 key
	PublicKey string                     `json:"public_key"`
	Scopes    map[string]json.RawMessage `json:"scopes"`
}

// ParseAuthorities reads the accredited authorities, example:
//
//	[{"id": "switch", "public_key": "MFkw...",
//	  "scopes": {"realm": {"federation": "eduroam", "realm_suffixes": ["ch", "li"]}}}]
func ParseAuthorities(raw []byte) (Authorities, error) {
	if err := crypto.CheckKeys(raw); err != nil {
		return nil, err
	}
	var configs []authorityConfig
	if err := json.Unmarshal(raw, &configs); err != nil {
		return nil, err
	}

	authorities := Authorities{}
	for i, config := range configs {
		if config.ID == "" {
			return nil, fmt.Errorf("authority %d: id is missing", i)
		}
		if _, exists := authorities[config.ID]; exists {
			return nil, fmt.Errorf("authority %q appears twice", config.ID)
		}
		key, err := ParsePublicKey(config.PublicKey)
		if err != nil {
			return nil, fmt.Errorf("authority %q: %v", config.ID, err)
		}
		if len(config.Scopes) == 0 {
			return nil, fmt.Errorf("authority %q: scopes is empty", config.ID)
		}
		for typeName, scope := range config.Scopes {
			t, ok := lookup(typeName)
			if !ok {
				return nil, fmt.Errorf("authority %q: unknown type %q", config.ID, typeName)
			}
			if err := t.CheckScope(scope); err != nil {
				return nil, fmt.Errorf("authority %q: scope for %q: %v", config.ID, typeName, err)
			}
		}
		authorities[config.ID] = &Authority{ID: config.ID, PublicKey: key, Scopes: config.Scopes}
	}
	return authorities, nil
}

// LoadAuthorities reads the authorities from a file (no path = None).
func LoadAuthorities(path string) (Authorities, error) {
	if path == "" {
		return Authorities{}, nil
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	authorities, err := ParseAuthorities(raw)
	if err != nil {
		return nil, fmt.Errorf("%s: %v", path, err)
	}
	return authorities, nil
}

// ParsePublicKey reads a base64 DER SubjectPublicKeyInfo of an ECDSA P-256 key.
func ParsePublicKey(encoded string) (*ecdsa.PublicKey, error) {
	der, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return nil, fmt.Errorf("public_key is not base64: %v", err)
	}
	parsed, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		return nil, fmt.Errorf("public_key: %v", err)
	}
	key, ok := parsed.(*ecdsa.PublicKey)
	if !ok || key.Curve.Params().Name != "P-256" {
		return nil, fmt.Errorf("public_key is not an ECDSA P-256 key")
	}
	return key, nil
}

// Check decides whether the map server accepts a record at time now, and returns its slot.
func (authorities Authorities) Check(record *crypto.NamedRecord, now time.Time) (slot string, err error) {
	if err := record.CheckStructure(); err != nil {
		return "", err
	}
	t, ok := lookup(record.Type)
	if !ok {
		return "", fmt.Errorf("unknown type %q", record.Type)
	}
	authority, ok := authorities[record.Authority]
	if !ok {
		return "", fmt.Errorf("unknown authority %q", record.Authority)
	}
	scope, ok := authority.Scopes[record.Type]
	if !ok {
		return "", fmt.Errorf("authority %q is not accredited for type %q", record.Authority, record.Type)
	}
	if !record.VerifySignature(authority.PublicKey) {
		return "", fmt.Errorf("signature of authority %q is invalid", record.Authority)
	}
	if _, notAfter, _ := record.Validity(); !notAfter.After(now) {
		return "", fmt.Errorf("record expired at %s", record.NotValidAfter)
	}

	slot, err = t.Check(record.Name, record.Payload, scope)
	if err != nil {
		return "", fmt.Errorf("%s %q: %v", record.Type, record.Name, err)
	}
	return slot, nil
}
