package server

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"time"

	"geopki/pkg/database"
	"geopki/pkg/named"

	"github.com/jackc/pgx/v5"
	"github.com/valyala/fasthttp"
)

// one row of the named_records table, for the admin page
type adminNamedEntry struct {
	Type      string `json:"type"`
	Name      string `json:"name"`
	Slot      string `json:"slot"`
	Authority string `json:"authority"`
	// false: pending until the next release
	Released bool `json:"released"`
	// the not_valid_after the server keeps (back-dated by a removal)
	NotValidAfter time.Time `json:"not_valid_after"`
	// expired: a released record leaves the map at the next release
	Expired bool `json:"expired"`
	// the authority is no longer in the authorities file; the record stays
	// until it expires or is removed, but its slot can't be renewed
	Accredited bool `json:"accredited"`
	// SHA-256 of the stored bytes, the record's hash in the named tree (base64)
	Hash   string          `json:"hash"`
	Record json.RawMessage `json:"record"`
}

type adminAuthority struct {
	ID string `json:"id"`
	// SHA-256 of the public key (SubjectPublicKeyInfo), hex, to compare with the authority's
	KeySHA256 string                     `json:"key_sha256"`
	Scopes    map[string]json.RawMessage `json:"scopes"`
}

// handler for GET /v1/admin/named: every named record (released and pending),
// the accredited authorities, the record types and the current named tree
func (env *EndpointHandlerEnv) getAdminNamed(ctx *fasthttp.RequestCtx) {
	if !env.receivedValidInsertionKey(ctx) {
		return
	}

	rows, err := database.ListNamedRecords(env.DbPool, ctx)
	if err != nil {
		fmt.Fprintf(os.Stderr, "listing named records failed: %v\n", err)
		errorHandler(ctx, fasthttp.StatusInternalServerError, "listing named records failed")
		return
	}

	now := time.Now()
	response := struct {
		Types       []string          `json:"types"`
		Authorities []adminAuthority  `json:"authorities"`
		TreeSize    int               `json:"tree_size"`
		TreeRoot    string            `json:"tree_root"`
		Records     []adminNamedEntry `json:"records"`
	}{
		Types:       named.Registered(),
		Authorities: []adminAuthority{},
		Records:     make([]adminNamedEntry, len(rows)),
	}

	for _, authority := range env.Authorities {
		entry := adminAuthority{ID: authority.ID, Scopes: authority.Scopes}
		if der, err := x509.MarshalPKIXPublicKey(authority.PublicKey); err == nil {
			sum := sha256.Sum256(der)
			entry.KeySHA256 = hex.EncodeToString(sum[:])
		}
		response.Authorities = append(response.Authorities, entry)
	}
	sort.Slice(response.Authorities, func(i, j int) bool { return response.Authorities[i].ID < response.Authorities[j].ID })

	env.SharedDataLock.RLock()
	if env.Named != nil {
		response.TreeSize = env.Named.Tree.Size()
		root := env.Named.Tree.Root()
		response.TreeRoot = hex.EncodeToString(root[:])
	}
	env.SharedDataLock.RUnlock()

	for i, row := range rows {
		_, accredited := env.Authorities[row.Authority]
		hash := sha256.Sum256(row.Record)
		record := json.RawMessage(row.Record)
		if !json.Valid(record) {
			record, _ = json.Marshal(string(row.Record))
		}
		response.Records[i] = adminNamedEntry{
			Type: row.Type, Name: row.Name, Slot: row.Slot, Authority: row.Authority,
			Released:      row.Released,
			NotValidAfter: row.NotValidAfter,
			Expired:       !row.NotValidAfter.After(now),
			Accredited:    accredited,
			Hash:          base64.StdEncoding.EncodeToString(hash[:]),
			Record:        record,
		}
	}

	body, err := json.Marshal(response)
	if err != nil {
		errorHandler(ctx, fasthttp.StatusInternalServerError, "marshaling response failed")
		return
	}
	ctx.SetContentType("application/json")
	ctx.SetStatusCode(fasthttp.StatusOK)
	ctx.SetBody(body)
}

// handler for POST /v1/admin/named/remove: {"records": [{type, name, slot,
// released}]}. A pending record is withdrawn right away; a released one is
// back-dated and leaves the map at the next release.
func (env *EndpointHandlerEnv) postAdminNamedRemove(ctx *fasthttp.RequestCtx) {
	if !env.receivedValidInsertionKey(ctx) {
		return
	}

	var request struct {
		Records []database.NamedRecordKey `json:"records"`
	}
	if err := json.Unmarshal(ctx.Request.Body(), &request); err != nil {
		errorHandler(ctx, fasthttp.StatusBadRequest, fmt.Sprintf("invalid request body: %v", err))
		return
	}
	if len(request.Records) == 0 {
		errorHandler(ctx, fasthttp.StatusBadRequest, "no records supplied")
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

	changed, err := database.RemoveNamedRecords(request.Records, time.Now(), tx, ctx)
	if err != nil {
		fmt.Fprintf(os.Stderr, "removing named records failed: %v\n", err)
		errorHandler(ctx, fasthttp.StatusInternalServerError, "removing named records failed")
		return
	}
	if err := tx.Commit(ctx); err != nil {
		fmt.Fprintf(os.Stderr, "commiting transaction failed: %v\n", err)
		errorHandler(ctx, fasthttp.StatusInternalServerError, "commiting transaction failed")
		return
	}

	body, _ := json.Marshal(struct {
		Success bool  `json:"success"`
		Removed int64 `json:"removed"`
	}{true, changed})
	ctx.SetContentType("application/json")
	ctx.SetStatusCode(fasthttp.StatusOK)
	ctx.SetBody(body)
}
