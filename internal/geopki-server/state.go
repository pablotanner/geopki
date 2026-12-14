package server

import (
	"crypto/ecdsa"
	"sync"

	"geopki/pkg/comm"
	"geopki/pkg/crypto"
	"geopki/pkg/named"

	"github.com/jackc/pgx/v5/pgxpool"
)

type EndpointHandlerEnv struct {
	DbPool *pgxpool.Pool
	// key used to sign cryptographic statements
	PrivateKey *ecdsa.PrivateKey
	// key for inserting certificates
	CertificateInsertionKeyHash []byte

	// the registration authorities accredited for named records
	Authorities named.Authorities

	// client for accessing the consistency tree
	ConsistencyClient *crypto.ConsistencyTreeClient

	// lock for accessing cached data or state data, not required for values defined
	// above since they never change
	SharedDataLock sync.RWMutex
	// lock for updating the DB
	UpdateLock sync.Mutex

	// caches the most recent SMH value
	CurrentSignedMapHead *comm.SignedMapHead
	// caches the most recent SCH value
	CurrentSignedConsistencyHead *comm.SignedConsistencyHead
	// caches the inclusion proof for the latest SCH value
	SchInclusionProof []byte
	// the named tree of the current map version
	Named *NamedSnapshot
}
