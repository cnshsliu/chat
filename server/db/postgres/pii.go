//go:build postgres
// +build postgres

package postgres

import (
	"github.com/tinode/chat/server/store"
	"github.com/tinode/chat/server/store/types"
)

// Personal data meets SQL in this adapter. store/encrypt_pii.go explains the
// construction; these helpers are the only places where a value is sealed on
// its way into a query and opened on its way out. With encryption off every
// helper returns its argument unchanged, so the queries are upstream's.

// lookupForms returns every stored form a lookup of value in field must try.
func lookupForms(field, value string) []string {
	if forms := store.FieldForms(field, value); forms != nil {
		return forms
	}
	return []string{value}
}

// lookupList expands every tag of a list into its stored forms, so that a
// DELETE ... IN (?) reaches rows sealed with any key of the ring and rows
// still in plaintext.
func lookupList(field string, tags []string) []string {
	var out []string
	for _, tag := range tags {
		out = append(out, lookupForms(field, tag)...)
	}
	return out
}

// openPublic opens a profile read from users.public or topics.public.
func openPublic(public any) (any, error) {
	return store.RestorePublic(public)
}

// sealUpdate copies an update map replacing the profile and the tags with
// their sealed forms; the caller's map is left alone. Nothing to seal: the
// map itself is returned.
func sealUpdate(tagField string, update map[string]any) (map[string]any, error) {
	if !store.EncryptionEnabled() {
		return update, nil
	}
	public, hasPublic := update["Public"]
	tags, hasTags := update["Tags"]
	if !hasPublic && !hasTags {
		return update, nil
	}
	out := make(map[string]any, len(update))
	for k, v := range update {
		out[k] = v
	}
	var err error
	if hasPublic {
		if out["Public"], err = store.ProtectPublic(public); err != nil {
			return nil, err
		}
	}
	if hasTags {
		if list, ok := tags.(types.StringSlice); ok {
			sealed, err := store.ProtectTags(tagField, list)
			if err != nil {
				return nil, err
			}
			out["Tags"] = types.StringSlice(sealed)
		}
	}
	return out, nil
}

// restoreUser opens the profile and the tags of users read from the database.
func restoreUser(users []types.User) ([]types.User, error) {
	if !store.EncryptionEnabled() {
		return users, nil
	}
	var err error
	for i := range users {
		if users[i].Public, err = store.RestorePublic(users[i].Public); err != nil {
			return nil, err
		}
		if users[i].Tags, err = store.RestoreTags(store.FieldUserTag, users[i].Tags); err != nil {
			return nil, err
		}
	}
	return users, nil
}

// restoreSubsPublic opens the profiles denormalized into subscriptions.
func restoreSubsPublic(subs []types.Subscription) ([]types.Subscription, error) {
	if !store.EncryptionEnabled() {
		return subs, nil
	}
	for i := range subs {
		pub, err := openPublic(subs[i].GetPublic())
		if err != nil {
			return nil, err
		}
		subs[i].SetPublic(pub)
	}
	return subs, nil
}

// tagQueryForms expands every tag of a search to the forms it may be stored
// in, in either tag table.
func tagQueryForms(query [][]string) [][]string {
	out := make([][]string, len(query))
	for i, group := range query {
		for _, tag := range group {
			for _, field := range []string{store.FieldUserTag, store.FieldTopicTag} {
				out[i] = append(out[i], lookupForms(field, tag)...)
			}
		}
	}
	return out
}

// credSynthForms returns every stored form of the uniqueness key of a
// credential: "method:<value>", or "<user>:method:<value>" when user is given.
func credSynthForms(method, user, value string) []string {
	var out []string
	for _, f := range lookupForms(store.FieldCredValue, value) {
		if user != "" {
			out = append(out, user+":"+method+":"+f)
		} else {
			out = append(out, method+":"+f)
		}
	}
	return out
}
