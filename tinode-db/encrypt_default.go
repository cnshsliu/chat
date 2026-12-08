//go:build !postgres

package main

import "errors"

func reencryptPii(report func(format string, args ...any)) (map[string]int, error) {
	return nil, errors.New("re-encryption: build tinode-db with -tags postgres")
}
