package server

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"geopki/pkg/comm"
	"geopki/pkg/crypto"
	"geopki/pkg/database"
	_ "geopki/pkg/extension/wifi" // registers the "realm" type

	"github.com/jackc/pgx/v5"
	"github.com/valyala/fasthttp"
	"google.golang.org/protobuf/proto"
)

// NamedSnapshot is the named tree of one map version, with its records.
type NamedSnapshot struct {
	Tree *crypto.NamedTree
	// the records under each key, as submitted
	Records map[crypto.SHA256Hash][][]byte
}

// BuildNamedSnapshot builds the named tree over the released records.
func BuildNamedSnapshot(records []database.ReleasedNamedRecord) (*NamedSnapshot, error) {
	snapshot := &NamedSnapshot{Records: map[crypto.SHA256Hash][][]byte{}}
	hashes := map[crypto.SHA256Hash][]crypto.SHA256Hash{}
	for _, r := range records {
		key := crypto.NamedKey(r.Type, r.Name)
		snapshot.Records[key] = append(snapshot.Records[key], r.Record)
		hashes[key] = append(hashes[key], sha256.Sum256(r.Record))
	}

	leaves := make([]crypto.NamedLeaf, 0, len(hashes))
	for key, recordHashes := range hashes {
		leaves = append(leaves, crypto.NamedLeaf{Key: key, RecordHashes: recordHashes})
	}
	tree, err := crypto.NewNamedTree(leaves)
	if err != nil {
		return nil, err
	}
	snapshot.Tree = tree
	return snapshot, nil
}

// LoadNamedSnapshot builds the named tree of the current map version from the database.
func LoadNamedSnapshot(q database.Querier, ctx context.Context) (*NamedSnapshot, error) {
	records, err := database.QueryReleasedNamedRecords(q, ctx)
	if err != nil {
		return nil, fmt.Errorf("reading the named records failed (does the named_records table exist? see database/tables/named_records.sql): %v", err)
	}
	return BuildNamedSnapshot(records)
}

// parses the body of a named record insertion: a JSON array of records
// (crypto.NamedRecord), each kept as submitted and checked against the
// accredited authorities
func (env *EndpointHandlerEnv) parseNamedRecords(body []byte, now time.Time) ([]database.PendingNamedRecord, error) {
	var raws []json.RawMessage
	if err := json.Unmarshal(body, &raws); err != nil {
		return nil, err
	}

	pending := make([]database.PendingNamedRecord, 0, len(raws))
	for i, raw := range raws {
		record, err := crypto.UnmarshalNamedRecord(raw)
		if err != nil {
			return nil, fmt.Errorf("record %d: %v", i, err)
		}
		slot, err := env.Authorities.Check(record, now)
		if err != nil {
			return nil, fmt.Errorf("record %d: %v", i, err)
		}
		_, notAfter, _ := record.Validity()
		pending = append(pending, database.PendingNamedRecord{
			Type:          record.Type,
			Name:          record.Name,
			Slot:          slot,
			Authority:     record.Authority,
			Record:        record.Marshaled,
			NotValidAfter: notAfter,
		})
	}
	return pending, nil
}

// handler for POST /v1/named: adds records for the next release
func (env *EndpointHandlerEnv) postNamed(ctx *fasthttp.RequestCtx) {
	if !env.receivedValidInsertionKey(ctx) {
		return
	}

	body := ctx.Request.Body()
	if string(ctx.Request.Header.ContentEncoding()) == "gzip" {
		var err error
		if body, err = ctx.Request.BodyGunzip(); err != nil {
			errorHandler(ctx, fasthttp.StatusBadRequest, "reading gzipped request body failed")
			return
		}
	}

	pending, err := env.parseNamedRecords(body, time.Now())
	if err != nil {
		errorHandler(ctx, fasthttp.StatusBadRequest, jsonEscape(fmt.Sprintf("supplied invalid named records, %v", err)))
		return
	}

	if !env.UpdateLock.TryLock() {
		errorHandler(ctx, fasthttp.StatusBadRequest, "update is already in progress, try again later")
		return
	}
	defer env.UpdateLock.Unlock()

	tx, err := env.DbPool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.Serializable})
	if err != nil {
		fmt.Fprintf(os.Stderr, "starting transaction failed: %v\n", err)
		errorHandler(ctx, fasthttp.StatusInternalServerError, "starting transaction failed")
		return
	}
	defer tx.Rollback(ctx)

	if err := database.AddPendingNamedRecords(pending, tx, ctx); err != nil {
		var taken *database.SlotTakenError
		if errors.As(err, &taken) {
			errorHandler(ctx, fasthttp.StatusConflict, jsonEscape(err.Error()))
			return
		}
		fmt.Fprintf(os.Stderr, "storing named records failed: %v\n", err)
		errorHandler(ctx, fasthttp.StatusInternalServerError, "storing named records failed")
		return
	}

	if err := tx.Commit(ctx); err != nil {
		fmt.Fprintf(os.Stderr, "commiting transaction failed: %v\n", err)
		errorHandler(ctx, fasthttp.StatusInternalServerError, "commiting transaction failed")
		return
	}

	ctx.SetStatusCode(fasthttp.StatusOK)
	ctx.SetBody([]byte(fmt.Sprintf("{\"success\":true, \"pending\":%d}", len(pending))))
}

// handler for GET /v1/named/<type>/<name>: the records under (type, name) in
// the current map version, with the proof (of inclusion or absence)
func (env *EndpointHandlerEnv) getNamed(ctx *fasthttp.RequestCtx) {
	recordType, name, ok := strings.Cut(strings.TrimPrefix(string(ctx.Path()), "/v1/named/"), "/")
	if !ok || recordType == "" || name == "" || len(recordType) > 255 || len(name) > 255 {
		errorHandler(ctx, fasthttp.StatusBadRequest, "expected /v1/named/<type>/<name>")
		return
	}

	// the snapshot and the heads must belong to the same map version
	env.SharedDataLock.RLock()
	defer env.SharedDataLock.RUnlock()

	key := crypto.NamedKey(recordType, name)
	response, err := proto.Marshal(&comm.NamedResponse{
		SignedConsistencyHead: env.CurrentSignedConsistencyHead,
		SignedMapHead:         env.CurrentSignedMapHead,
		InclusionProof:        env.SchInclusionProof,
		Records:               env.Named.Records[key],
		Proof:                 env.Named.Tree.Prove(key).Proto(),
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "failed marshaling response: %v\n", err)
		errorHandler(ctx, fasthttp.StatusInternalServerError, "failed marshaling response")
		return
	}

	ctx.SetStatusCode(fasthttp.StatusOK)
	ctx.SetBody(response)
}

// escapes a message for errorHandler's JSON string
func jsonEscape(s string) string {
	escaped, _ := json.Marshal(s)
	return string(escaped[1 : len(escaped)-1])
}
