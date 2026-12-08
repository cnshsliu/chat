//go:build postgres
// +build postgres

package postgres

import (
	"context"
	"errors"
	"fmt"

	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/tinode/chat/server/db/common"

	"github.com/tinode/chat/server/store"
	t "github.com/tinode/chat/server/store/types"
)

// registered is the adapter the store opens (see init).
var registered *adapter

// ReencryptPii seals every row of the columns that hold personal data with
// the active key of the ring: rows still in plaintext (written before
// encryption was enabled) and rows sealed with a key that is no longer active.
// It is the one-shot conversion behind tinode-db -encrypt-pii. The chat server
// must be stopped while it runs: it reads a row, seals the value and writes
// the row back, and a write of the server in between would be lost.
//
// The counts returned are the rows written back, per table. Nothing to seal
// gives zero counts.
//
// Two rows that become the same value once sealed (a plaintext row and a
// sealed row for one login, tag or credential) cannot both be written: the
// unique index refuses the second one and the error names the table. Delete
// one of the two rows by hand and run again. Each table is one transaction:
// the tables converted before it stay converted, the failing one does not.
func ReencryptPii(report func(format string, args ...any)) (map[string]int, error) {
	if registered == nil || !registered.IsOpen() {
		return nil, errors.New("re-encryption: the store is not open")
	}
	if !store.EncryptionEnabled() {
		return nil, errors.New(`re-encryption: no "encryption" block in the config (or TINODE_MASTER_KEY)`)
	}

	a := registered
	counts := make(map[string]int)
	ctx, cancel := a.getContext()
	if cancel != nil {
		defer cancel()
	}

	steps := []struct {
		name string
		run  func(ctx context.Context, tx pgx.Tx) (int, error)
	}{
		{"auth", a.reencryptAuth},
		{"credentials", a.reencryptCreds},
		{"usertags", func(ctx context.Context, tx pgx.Tx) (int, error) {
			return reencryptTags(ctx, tx, "usertags", "userid", store.FieldUserTag)
		}},
		{"topictags", func(ctx context.Context, tx pgx.Tx) (int, error) {
			return reencryptTags(ctx, tx, "topictags", "topic", store.FieldTopicTag)
		}},
		{"users", func(ctx context.Context, tx pgx.Tx) (int, error) {
			return reencryptProfiles(ctx, tx, "users")
		}},
		{"topics", func(ctx context.Context, tx pgx.Tx) (int, error) {
			return reencryptProfiles(ctx, tx, "topics")
		}},
	}
	for _, step := range steps {
		n, err := inTx(ctx, a.db, step.run)
		counts[step.name] = n
		if err != nil {
			return counts, fmt.Errorf("re-encryption of %s: %w", step.name, err)
		}
		if report != nil {
			report("re-encryption: %s: %d row(s) sealed again", step.name, n)
		}
	}
	return counts, nil
}

// inTx runs body in a transaction and returns its count when committed.
func inTx(ctx context.Context, db *pgxpool.Pool, body func(ctx context.Context, tx pgx.Tx) (int, error)) (int, error) {
	tx, err := db.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return 0, err
	}
	n, err := body(ctx, tx)
	if err != nil {
		tx.Rollback(ctx)
		return 0, err
	}
	return n, tx.Commit(ctx)
}

// reencryptAuth seals auth.uname ("<scheme>:<login>").
func (a *adapter) reencryptAuth(ctx context.Context, tx pgx.Tx) (int, error) {
	rows, err := tx.Query(ctx, "SELECT id,uname FROM auth")
	if err != nil {
		return 0, err
	}
	defer rows.Close()
	type row struct {
		id  int64
		old string
		new string
	}
	var work []row
	for rows.Next() {
		var r row
		if err = rows.Scan(&r.id, &r.old); err != nil {
			return 0, err
		}
		if r.new, err = store.ReencryptPiiString(store.FieldAuthUname, r.old); err != nil {
			return 0, fmt.Errorf("auth row %d: %w", r.id, err)
		}
		if r.new != r.old {
			work = append(work, r)
		}
	}
	if err = rows.Err(); err != nil {
		return 0, err
	}
	// The rows are read to the end before anything is written.
	for _, r := range work {
		if _, err = tx.Exec(ctx, "UPDATE auth SET uname=$1 WHERE id=$2", r.new, r.id); err != nil {
			return 0, fmt.Errorf("login '%s': %w", r.old, err)
		}
	}
	return len(work), nil
}

// reencryptCreds seals credentials.value and composes credentials.synthetic
// from it: "method:value", or "<userid>:method:value" for an unvalidated one.
func (a *adapter) reencryptCreds(ctx context.Context, tx pgx.Tx) (int, error) {
	rows, err := tx.Query(ctx, "SELECT id,userid,method,value,done,synthetic FROM credentials")
	if err != nil {
		return 0, err
	}
	defer rows.Close()
	type row struct {
		id, userid               int64
		method, value, synth, nv string
		ns                       string
	}
	var work []row
	for rows.Next() {
		var r row
		var done bool
		if err = rows.Scan(&r.id, &r.userid, &r.method, &r.value, &done, &r.synth); err != nil {
			return 0, err
		}
		if r.nv, err = store.ReencryptPiiString(store.FieldCredValue, r.value); err != nil {
			return 0, fmt.Errorf("credential row %d: %w", r.id, err)
		}
		r.ns = r.method + ":" + r.nv
		if !done {
			r.ns = fmt.Sprint(r.userid) + ":" + r.ns
		}
		if r.nv != r.value || r.ns != r.synth {
			work = append(work, r)
		}
	}
	if err = rows.Err(); err != nil {
		return 0, err
	}
	for _, r := range work {
		if _, err = tx.Exec(ctx, "UPDATE credentials SET value=$1,synthetic=$2 WHERE id=$3", r.nv, r.ns, r.id); err != nil {
			return 0, fmt.Errorf("credential '%s:%s': %w", r.method, r.value, err)
		}
	}
	return len(work), nil
}

// reencryptTags seals the tag column of a tag table, one row per tag.
func reencryptTags(ctx context.Context, tx pgx.Tx, table, key, field string) (int, error) {
	rows, err := tx.Query(ctx, "SELECT "+key+",tag FROM "+table)
	if err != nil {
		return 0, err
	}
	type row struct{ owner, old, new string }
	var work []row
	for rows.Next() {
		var r row
		if err = rows.Scan(&r.owner, &r.old); err != nil {
			rows.Close()
			return 0, err
		}
		if r.new, err = store.ReencryptPiiString(field, r.old); err != nil {
			rows.Close()
			return 0, fmt.Errorf("tag '%s': %w", r.old, err)
		}
		if r.new != r.old {
			work = append(work, r)
		}
	}
	if err = rows.Err(); err != nil {
		rows.Close()
		return 0, err
	}
	rows.Close()
	for _, r := range work {
		if _, err = tx.Exec(ctx, "UPDATE "+table+" SET tag=$1 WHERE "+key+"=$2 AND tag=$3", r.new, r.owner, r.old); err != nil {
			return 0, fmt.Errorf("tag '%s': %w", r.old, err)
		}
	}
	return len(work), nil
}

// reencryptProfiles seals the profile (public) and the tags array of the
// users or topics table. Only rows with something to seal are written.
func reencryptProfiles(ctx context.Context, tx pgx.Tx, table string) (int, error) {
	field := store.FieldUserTag
	if table == "topics" {
		field = store.FieldTopicTag
	}
	rows, err := tx.Query(ctx, "SELECT id,public,tags FROM "+table)
	if err != nil {
		return 0, err
	}
	defer rows.Close()
	type row struct {
		id         int64
		public, np any
		nt         t.StringSlice
	}
	var work []row
	for rows.Next() {
		var r row
		var tags t.StringSlice
		if err = rows.Scan(&r.id, &r.public, &tags); err != nil {
			return 0, err
		}
		if r.np, err = store.ReencryptPiiJSON(r.public); err != nil {
			return 0, fmt.Errorf("%s row %d, profile: %w", table, r.id, err)
		}
		if plain, err := store.RestoreTags(field, tags); err != nil {
			return 0, fmt.Errorf("%s row %d, tags: %w", table, r.id, err)
		} else if r.nt, err = store.ProtectTags(field, plain); err != nil {
			return 0, err
		}
		if fmt.Sprint(r.np) != fmt.Sprint(r.public) || strings.Join(r.nt, "\x00") != strings.Join(tags, "\x00") {
			work = append(work, r)
		}
	}
	if err = rows.Err(); err != nil {
		return 0, err
	}
	for _, r := range work {
		if _, err = tx.Exec(ctx, "UPDATE "+table+" SET public=$1,tags=$2 WHERE id=$3", common.ToJSON(r.np), r.nt, r.id); err != nil {
			return 0, fmt.Errorf("%s row %d: %w", table, r.id, err)
		}
	}
	return len(work), nil
}
