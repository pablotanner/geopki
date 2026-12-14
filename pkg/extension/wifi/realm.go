package wifi

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"regexp"
	"strings"

	"geopki/pkg/crypto"
	"geopki/pkg/named"
)

// RealmType is the named record type for a home realm: how a device
// authenticates its users to their own institution, wherever they roam. Its
// name is the realm ("ethz.ch"). A site's GeoCertificate describes the servers
// of its local users; a visitor's servers are the home realm's, which no site
// can register, so they are looked up here by name.
const RealmType = "realm"

// RealmVersion is the version of the realm payload format.
const RealmVersion = 1

func init() {
	named.Register(RealmType, named.Type{Check: checkRealm, CheckScope: checkRealmScope})
}

// Realm is the payload of a realm record: one realm in one federation, as a
// supplicant needs it to pin the realm's RADIUS servers. It mirrors an AAA
// domain of the wifi extension, plus what only a home realm has.
type Realm struct {
	Version int `json:"version"`

	// the realm, equal to the record's name
	Realm string `json:"realm"`
	// the roaming federation ("eduroam"); a realm's servers are per federation,
	// so a client only uses the record of the visited site's federation
	Federation string `json:"federation"`

	// the home institution, for the user interface only
	DisplayName string `json:"display_name,omitempty"`
	SupportURL  string `json:"support_url,omitempty"`

	EAPMethods []EAPMethod `json:"eap_methods"`
	// the anonymous identity sent outside the tunnel, e.g. "anonymous@ethz.ch"
	OuterIdentity string `json:"outer_identity,omitempty"`
	// the realm's servers; each has names and CA certificates, since a
	// supplicant needs the CA itself, not only its hash
	Servers []AuthServer `json:"servers"`
}

// RealmScope is a registration authority's scope for realm records.
type RealmScope struct {
	// the federation it registers realms for
	Federation string `json:"federation"`
	// the realms it may register: each suffix covers itself and every realm
	// below it ("ch" covers "ethz.ch"); "." covers every realm
	RealmSuffixes []string `json:"realm_suffixes"`
}

// a realm is a DNS name in lower case
var realmRe = regexp.MustCompile(`^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

// a realm suffix: one or more DNS labels in lower case
var suffixRe = regexp.MustCompile(`^[a-z0-9]([a-z0-9.-]*[a-z0-9])?$`)

// ParseRealm reads and validates a realm payload.
func ParseRealm(raw json.RawMessage) (*Realm, error) {
	if err := crypto.CheckKeys(raw); err != nil {
		return nil, err
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	realm := new(Realm)
	if err := decoder.Decode(realm); err != nil {
		return nil, err
	}
	if _, err := decoder.Token(); err != io.EOF {
		return nil, fmt.Errorf("trailing data after the realm")
	}
	if err := realm.validate(); err != nil {
		return nil, err
	}
	return realm, nil
}

func (realm *Realm) validate() error {
	if realm.Version != RealmVersion {
		return fmt.Errorf("unsupported version %d, expected %d", realm.Version, RealmVersion)
	}
	if len(realm.Realm) > 253 || !realmRe.MatchString(realm.Realm) {
		return fmt.Errorf("realm %q is not a lower-case DNS name", realm.Realm)
	}
	if realm.Federation == "" {
		return fmt.Errorf("federation is missing")
	}
	if len(realm.EAPMethods) == 0 {
		return fmt.Errorf("eap_methods is empty")
	}
	for i, method := range realm.EAPMethods {
		if method.Method == "" {
			return fmt.Errorf("eap_methods[%d]: method is missing", i)
		}
	}
	if len(realm.Servers) == 0 {
		return fmt.Errorf("servers is empty")
	}
	for i, server := range realm.Servers {
		if len(server.Names) == 0 {
			return fmt.Errorf("servers[%d]: names is empty", i)
		}
		if len(server.CACertificates) == 0 {
			return fmt.Errorf("servers[%d]: ca_certificates is empty", i)
		}
		if err := server.validate(); err != nil {
			return fmt.Errorf("servers[%d]: %v", i, err)
		}
	}
	return nil
}

func parseRealmScope(raw json.RawMessage) (*RealmScope, error) {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	scope := new(RealmScope)
	if err := decoder.Decode(scope); err != nil {
		return nil, err
	}
	if scope.Federation == "" {
		return nil, fmt.Errorf("federation is missing")
	}
	if len(scope.RealmSuffixes) == 0 {
		return nil, fmt.Errorf("realm_suffixes is empty")
	}
	for _, suffix := range scope.RealmSuffixes {
		if suffix != "." && !suffixRe.MatchString(suffix) {
			return nil, fmt.Errorf("realm suffix %q is not a lower-case DNS name", suffix)
		}
	}
	return scope, nil
}

func checkRealmScope(raw json.RawMessage) error {
	_, err := parseRealmScope(raw)
	return err
}

// covers reports whether the scope includes realm.
func (scope *RealmScope) covers(realm string) bool {
	for _, suffix := range scope.RealmSuffixes {
		if suffix == "." || realm == suffix || strings.HasSuffix(realm, "."+suffix) {
			return true
		}
	}
	return false
}

// the type's check (from named.Type): the payload is a valid realm, the
// record's name is that realm, and the authority's scope covers it
func checkRealm(name string, payload json.RawMessage, rawScope json.RawMessage) (string, error) {
	realm, err := ParseRealm(payload)
	if err != nil {
		return "", err
	}
	if realm.Realm != name {
		return "", fmt.Errorf("payload is for realm %q", realm.Realm)
	}

	scope, err := parseRealmScope(rawScope)
	if err != nil {
		return "", fmt.Errorf("authority's scope: %v", err)
	}
	if realm.Federation != scope.Federation {
		return "", fmt.Errorf("authority is accredited for federation %q, not %q", scope.Federation, realm.Federation)
	}
	if !scope.covers(realm.Realm) {
		return "", fmt.Errorf("authority is not accredited for this realm")
	}

	// one record per federation
	return realm.Federation, nil
}
