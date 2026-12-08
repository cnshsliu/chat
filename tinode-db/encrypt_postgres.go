//go:build postgres

package main

import (
	"github.com/tinode/chat/server/db/postgres"
)

// reencryptPii seals the personal data of an existing database; only the
// PostgreSQL adapter is built with this binary.
func reencryptPii(report func(format string, args ...any)) (map[string]int, error) {
	return postgres.ReencryptPii(report)
}
