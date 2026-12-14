package database

import (
	"context"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
)

// Querier is a transaction or a connection pool.
type Querier interface {
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
}

// PendingNamedRecord is a record accepted for the next release.
type PendingNamedRecord struct {
	Type, Name, Slot, Authority string
	Record                      []byte
	NotValidAfter               time.Time
}

// AddPendingNamedRecords stores records for the next release. A record
// replaces the pending one of its slot. Only the authority that holds a slot
// may write to it: if another authority's record (released or pending) is in
// any slot of the batch, nothing is stored and an error says which.
func AddPendingNamedRecords(records []PendingNamedRecord, tx pgx.Tx, ctx context.Context) error {
	for _, r := range records {
		var holder string
		err := tx.QueryRow(ctx,
			"SELECT authority FROM named_records WHERE record_type = $1 AND name = $2 AND slot = $3 AND authority <> $4 LIMIT 1",
			r.Type, r.Name, r.Slot, r.Authority,
		).Scan(&holder)
		if err == nil {
			return &SlotTakenError{Type: r.Type, Name: r.Name, Slot: r.Slot, Holder: holder}
		}
		if err != pgx.ErrNoRows {
			return err
		}

		_, err = tx.Exec(ctx,
			"INSERT INTO named_records (record_type, name, slot, released, authority, record, not_valid_after) "+
				"VALUES ($1, $2, $3, false, $4, $5, $6) "+
				"ON CONFLICT (record_type, name, slot, released) DO UPDATE "+
				"SET authority = EXCLUDED.authority, record = EXCLUDED.record, not_valid_after = EXCLUDED.not_valid_after",
			r.Type, r.Name, r.Slot, r.Authority, r.Record, r.NotValidAfter,
		)
		if err != nil {
			return err
		}
	}
	return nil
}

// SlotTakenError: another authority holds the slot (first come, first served).
type SlotTakenError struct {
	Type, Name, Slot, Holder string
}

func (e *SlotTakenError) Error() string {
	return fmt.Sprintf("%s %q (%s) is held by authority %q", e.Type, e.Name, e.Slot, e.Holder)
}

// ReleaseNamedRecords makes the pending records part of the next map version:
// each replaces the released record of its slot. Records that expired before
// t are removed.
func ReleaseNamedRecords(t time.Time, tx pgx.Tx, ctx context.Context) error {
	_, err := tx.Exec(ctx,
		"DELETE FROM named_records r WHERE r.released AND EXISTS ("+
			"SELECT 1 FROM named_records p WHERE NOT p.released "+
			"AND p.record_type = r.record_type AND p.name = r.name AND p.slot = r.slot)",
	)
	if err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, "UPDATE named_records SET released = true WHERE NOT released"); err != nil {
		return err
	}
	_, err = tx.Exec(ctx, "DELETE FROM named_records WHERE not_valid_after < $1", t)
	return err
}

// ReleasedNamedRecord is a record of the current map version.
type ReleasedNamedRecord struct {
	Type, Name string
	Record     []byte
}

// QueryReleasedNamedRecords returns the records of the current map version.
func QueryReleasedNamedRecords(q Querier, ctx context.Context) ([]ReleasedNamedRecord, error) {
	rows, err := q.Query(ctx, "SELECT record_type, name, record FROM named_records WHERE released")
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var records []ReleasedNamedRecord
	for rows.Next() {
		var r ReleasedNamedRecord
		if err := rows.Scan(&r.Type, &r.Name, &r.Record); err != nil {
			return nil, err
		}
		records = append(records, r)
	}
	return records, rows.Err()
}

// NamedRecordRow is a row of the named_records table, for the admin listing.
type NamedRecordRow struct {
	Type, Name, Slot, Authority string
	Released                    bool
	Record                      []byte
	NotValidAfter               time.Time
}

// ListNamedRecords returns every named record, released and pending.
func ListNamedRecords(q Querier, ctx context.Context) ([]NamedRecordRow, error) {
	rows, err := q.Query(ctx,
		"SELECT record_type, name, slot, released, authority, record, not_valid_after FROM named_records "+
			"ORDER BY record_type, name, slot, released DESC")
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var records []NamedRecordRow
	for rows.Next() {
		var r NamedRecordRow
		if err := rows.Scan(&r.Type, &r.Name, &r.Slot, &r.Released, &r.Authority, &r.Record, &r.NotValidAfter); err != nil {
			return nil, err
		}
		records = append(records, r)
	}
	return records, rows.Err()
}

// NamedRecordKey identifies a row of the named_records table.
type NamedRecordKey struct {
	Type     string `json:"type"`
	Name     string `json:"name"`
	Slot     string `json:"slot"`
	Released bool   `json:"released"`
}

// RemoveNamedRecords takes records out, like ExpireCertificates: a pending
// record is withdrawn right away (it was never in the map), a released one
// is back-dated to t and leaves the map at the next release. Returns the
// number of rows changed.
func RemoveNamedRecords(keys []NamedRecordKey, t time.Time, tx pgx.Tx, ctx context.Context) (int64, error) {
	var changed int64
	for _, k := range keys {
		var sql string
		var args []any
		if k.Released {
			sql = "UPDATE named_records SET not_valid_after = $5 WHERE record_type = $1 AND name = $2 AND slot = $3 AND released = $4 AND not_valid_after > $5"
			args = []any{k.Type, k.Name, k.Slot, true, t}
		} else {
			sql = "DELETE FROM named_records WHERE record_type = $1 AND name = $2 AND slot = $3 AND released = $4"
			args = []any{k.Type, k.Name, k.Slot, false}
		}
		tag, err := tx.Exec(ctx, sql, args...)
		if err != nil {
			return changed, err
		}
		changed += tag.RowsAffected()
	}
	return changed, nil
}
