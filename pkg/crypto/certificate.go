package crypto

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"geopki/pkg/bitstring"

	mapset "github.com/deckarep/golang-set/v2"
	"github.com/golang/geo/s2"
)

// a linear ring as defined in https://www.rfc-editor.org/rfc/rfc7946#section-3.1.6
type LinearRing = [][2]float64

// the first element is a list of exterior rings, the second one a list of interior rings
type ExteriorInteriorRings = [2][]LinearRing

type GeoCertArea struct {
	Coordinates ExteriorInteriorRings `json:"coordinates"`
	Type        string                `json:"type"`
}

// compute S2 loops from a geo cert area
// note that Loops are simply a polygon representation and no computations based on the shape
// is performed in this function
func (area *GeoCertArea) Loops() ([]*s2.Loop, error) {
	if area.Type != "MultiPolygon" {
		return nil, fmt.Errorf("area.Type must be equal to 'MultiPolygon'")
	}

	exteriorRing := area.Coordinates[0]

	loops := make([]*s2.Loop, len(exteriorRing))
	for i, polygon := range exteriorRing {

		// remove last point that is equal to the first and not needed by s2
		polygon = polygon[:len(polygon)-1]

		// array of ccw order points of the loop
		pts := make([]s2.Point, 0, len(polygon))
		// also keep a set of the points to check for duplicate vertices
		certificateStringHashes := mapset.NewThreadUnsafeSet[s2.Point]()

		for i, pt := range polygon {
			// geojson is (longitude, latitude), see https://datatracker.ietf.org/doc/html/rfc7946#section-3.1.1
			p := s2.PointFromLatLng(s2.LatLngFromDegrees(pt[1], pt[0]))

			if i == 0 || !pts[len(pts)-1].ApproxEqual(p) {
				if certificateStringHashes.Contains(p) {
					// Loops are not allowed to have any duplicate vertices (whether adjacent or not).
					// https://pkg.go.dev/github.com/golang/geo@v0.0.0-20230421003525-6adc56603217/s2#Loop
					return nil, fmt.Errorf("loop contains duplicate vertices")
				}

				// add point to the polygon and the set for duplicate checks
				pts = append(pts, p)
				certificateStringHashes.Add(p)
			}
			// otherwise skip this point, equal to the last one -> fix loop
		}

		loops[i] = s2.LoopFromPoints(pts)

		if loops[i].Area() > 12 {
			// fmt.Printf("Warning: changing order of polygon: %s\n", bitstring.LoopToGeoJson(loops[i]))

			// this loop covers almost the whole world, is likely not right-hand rule sorted
			// -> reverse
			for i, j := 0, len(pts)-1; i < j; i, j = i+1, j-1 {
				pts[i], pts[j] = pts[j], pts[i]
			}

			loops[i] = s2.LoopFromPoints(pts)
		}

		err := loops[i].Validate()
		if err != nil {
			fmt.Printf("%s\n", bitstring.LoopToGeoJsonFeature(loops[i]))
			return nil, fmt.Errorf("created invalid loop: %v", err)
		}
	}

	return loops, nil
}

// CertificateVersion is the version of the core certificate format in this
// package. It versions the core fields below, independently of any extension's
// own version (see e.g. pkg/extension/wifi). A certificate declares it in the
// `version` field; the server rejects any other value on insert, and a client
// that doesn't know the version treats the certificate as unreadable.
const CertificateVersion = 1

// this is a mock certificate format until proper x509 extensions are defined
//
// The core fields bind a domain to areas. Everything a particular kind of
// certificate says beyond that (a shop's opening hours, a WiFi network's
// identity, etc.) goes into a named extension, analogous to x509 extensions.
// The map server stores and proves certificates of every kind the same way and a
// query returns all certificates of an area, so a client can verify completeness
// (that no certificate was withheld). Each client then uses the extensions it understands
// and is interested in. See pkg/extension
type GeoCertificate struct {
	// format version of the core certificate, see CertificateVersion
	Version int `json:"version"`

	CertificateId string `json:"certificate_id"`
	Domain        string `json:"domain"`

	// a list of areas associated with this certificate
	Areas []GeoCertArea `json:"areas"`
	// for each of the areas the minimum and maximum altitudes
	AreasAltitude [][2]float64 `json:"areas_altitude"`

	// optional, the earliest time the certificate is valid
	NotValidBefore string `json:"not_valid_before,omitempty"`

	NotValidAfter string `json:"not_valid_after"`

	// names of extensions a client must understand to use this certificate
	// otherwise it must ignore them
	Critical []string `json:"critical,omitempty"`

	// extensions by name, e.g. "wifi", exactly as the certificate contains them
	Extensions map[string]json.RawMessage `json:"extensions,omitempty"`

	// the marshaled json string
	MarshaledCert []byte `json:"-"`
}

// unmarshals a geo certificate and keeps the marshaled bytes as they are, so
// the certificate's hash covers exactly what its issuer submitted, including
// extensions this code doesn't know
func UnmarshalGeoCertificate(marshaledCertificate []byte) (*GeoCertificate, error) {
	certificate := new(GeoCertificate)
	err := json.Unmarshal(marshaledCertificate, certificate)
	if err != nil {
		return nil, err
	}

	certificate.MarshaledCert = marshaledCertificate

	return certificate, nil
}

// checks the fields every certificate needs before it can be indexed
func (cert *GeoCertificate) CheckStructure() error {
	if cert.MarshaledCert != nil {
		if err := checkCoreKeys(cert.MarshaledCert); err != nil {
			return fmt.Errorf("certificate %s: %v", cert.CertificateId, err)
		}
	}
	if cert.CertificateId == "" {
		return fmt.Errorf("certificate_id is missing")
	}
	if cert.Domain == "" {
		return fmt.Errorf("certificate %s: domain is missing", cert.CertificateId)
	}
	if cert.NotValidAfter == "" {
		return fmt.Errorf("certificate %s: not_valid_after is missing", cert.CertificateId)
	}
	if len(cert.Areas) == 0 {
		return fmt.Errorf("certificate %s: areas is empty", cert.CertificateId)
	}
	// BitStrings reads one altitude range per area
	if len(cert.AreasAltitude) != len(cert.Areas) {
		return fmt.Errorf(
			"certificate %s: %d areas but %d altitude ranges",
			cert.CertificateId, len(cert.Areas), len(cert.AreasAltitude),
		)
	}
	// an extension's name is its type in the tree, where an entry stores its
	// length in one byte (see NewEntry), and the empty type means no extension
	for name := range cert.Extensions {
		if name == "" || len(name) > 255 {
			return fmt.Errorf("certificate %s: extension name must have 1 to 255 bytes", cert.CertificateId)
		}
	}
	// checked last, so a certificate's other structural problems are reported
	// first; a well-formed certificate of an unknown version is unreadable
	if cert.Version != CertificateVersion {
		return fmt.Errorf(
			"certificate %s: unsupported version %d, expected %d",
			cert.CertificateId, cert.Version, CertificateVersion,
		)
	}
	return nil
}

// whether the certificate contains an extension with the given name
func (cert *GeoCertificate) HasExtension(name string) bool {
	_, ok := cert.Extensions[name]
	return ok
}

// returns the marshaled certificate
func (cert *GeoCertificate) Marshal() []byte {
	return cert.MarshaledCert
}

// returns a version of the certificate
func (cert *GeoCertificate) JSON() string {
	return string(cert.MarshaledCert)
}

// computes the hash of a geo cert
func (cert *GeoCertificate) Hash() SHA256Hash {
	return sha256.Sum256(cert.MarshaledCert)
}

// computes the SMT nodes for a given geo certificate and a relative grid suze 'fGrow'
func (cert *GeoCertificate) BitStrings(fGrow float64) ([]*bitstring.RawBitStringPair, error) {
	bitstrings := make([]*bitstring.RawBitStringPair, 0)

	for i, area := range cert.Areas {
		altitude := cert.AreasAltitude[i]
		altitudeMin := altitude[0]
		altitudeMax := altitude[1]

		loops, err := area.Loops()
		if err != nil {
			return nil, err
		}

		polygons := make([]bitstring.Geometry2D, len(loops))
		for i, loop := range loops {
			polygons[i] = &bitstring.S2Geometry2D{
				Loop: loop,
			}
		}

		bs, err := bitstring.ExtrudedPolygonsToBitStringPairs(polygons, altitudeMin, altitudeMax, fGrow)
		if err != nil {
			return nil, err
		}

		bitstrings = append(bitstrings, bs...)
	}

	return bitstrings, nil
}
