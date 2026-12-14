-- Table: named_records
--
-- The records of the named tree (see pkg/crypto/named_tree.go and pkg/named).
-- Released records form the named tree of the current map version; pending
-- ones (released = false) join it at the next release, replacing the released
-- record of their slot. The map server rebuilds the tree in memory from the
-- released records, so their hashes and keys are not stored.

CREATE TABLE IF NOT EXISTS named_records
(
    record_type text NOT NULL,
    name text NOT NULL,
    -- the records of one name that replace each other, e.g. a realm's federation
    slot text NOT NULL,
    released boolean NOT NULL,
    -- the registration authority that holds the slot
    authority text NOT NULL,
    -- the record as submitted (crypto.NamedRecord)
    record bytea NOT NULL,
    not_valid_after timestamp with time zone NOT NULL,
    CONSTRAINT named_records_pkey PRIMARY KEY (record_type, name, slot, released)
);
