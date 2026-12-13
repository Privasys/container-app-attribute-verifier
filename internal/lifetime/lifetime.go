// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

// Package lifetime holds how long each verified attribute stays valid in a
// credential or a source proof (F5 decision 8, agreed with Bertrand on
// 2026-12-13). It is the only place these lifetimes live: the verifier
// writes the result into each credential's exp, and the wallet reads that
// exp, so there is nothing to keep in step elsewhere.
package lifetime

import (
	"errors"
	"fmt"
	"sort"
	"time"
)

const day = 24 * time.Hour

// The agreed lifetimes. A year is 365 days and a month 30; exp is rounded
// down to the first of its month anyway, so the odd day never shows.
const (
	Email    = 3 * 365 * day // an address once proven rarely changes hands
	Phone    = 2 * 365 * day // numbers are recycled more often than emails
	Profile  = 2 * 365 * day // a provider's name, picture, locale
	Address  = 365 * day     // people move
	Document = 10 * 365 * day
)

// Class is how an attribute ages.
type Class struct {
	Max time.Duration
	// ByDocument says the credential also ends when the ID document it was
	// read from expires, so the issuer must know that expiry.
	ByDocument bool
}

// classes covers every attribute the verifier may issue. An attribute it
// does not name is refused: a new attribute gets a lifetime decided for it
// before it can be issued, never a default.
//
// Not here, on purpose: the bare birthdate and nationality (self-asserted
// keys, which no verifier proves), and document_valid and age_band, which
// the identity enclave derives at disclosure time and which would go stale
// inside a long-lived credential.
var classes = map[string]Class{
	"email": {Max: Email},

	"phone_number": {Max: Phone},

	"name":        {Max: Profile},
	"given_name":  {Max: Profile},
	"family_name": {Max: Profile},
	"nickname":    {Max: Profile},
	"picture":     {Max: Profile},
	"locale":      {Max: Profile},

	"address":         {Max: Address},
	"billing_country": {Max: Address},

	"given_name_id":   {Max: Document, ByDocument: true},
	"family_name_id":  {Max: Document, ByDocument: true},
	"birthdate_id":    {Max: Document, ByDocument: true},
	"nationality_id":  {Max: Document, ByDocument: true},
	"picture_id":      {Max: Document, ByDocument: true},
	"document_number": {Max: Document, ByDocument: true},
	"document_type":   {Max: Document, ByDocument: true},
	"sex":             {Max: Document, ByDocument: true},
	"issuing_state":   {Max: Document, ByDocument: true},
	"doc_expiry":      {Max: Document, ByDocument: true},
	"place_of_birth":  {Max: Document, ByDocument: true},
	"personal_number": {Max: Document, ByDocument: true},
	"age_over_18":     {Max: Document, ByDocument: true},
	"age_over_21":     {Max: Document, ByDocument: true},
}

// ErrNoDocExpiry refuses a document attribute whose document expiry is
// unknown: without it the credential could outlive the document.
var ErrNoDocExpiry = errors.New("lifetime: a document attribute needs the document's expiry")

// For returns the lifetime of a credential carrying attrs: the shortest
// of their lifetimes, and whether the document's expiry also caps it.
func For(attrs []string) (time.Duration, bool, error) {
	if len(attrs) == 0 {
		return 0, false, errors.New("lifetime: no attribute")
	}
	var min time.Duration
	byDoc := false
	sorted := append([]string(nil), attrs...)
	sort.Strings(sorted)
	for _, a := range sorted {
		c, ok := classes[a]
		if !ok {
			return 0, false, fmt.Errorf("lifetime: %q has no agreed lifetime", a)
		}
		if min == 0 || c.Max < min {
			min = c.Max
		}
		byDoc = byDoc || c.ByDocument
	}
	return min, byDoc, nil
}

// Check returns the lifetime for attrs and refuses document attributes
// with no known document expiry.
func Check(attrs []string, docExpiry time.Time) (time.Duration, error) {
	d, byDoc, err := For(attrs)
	if err != nil {
		return 0, err
	}
	if byDoc && docExpiry.IsZero() {
		return 0, ErrNoDocExpiry
	}
	return d, nil
}

// Known reports whether attr has an agreed lifetime.
func Known(attr string) bool {
	_, ok := classes[attr]
	return ok
}
