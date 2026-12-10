// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 dap <mail@davidalvarezp.com> - https://github.com/davidalvarezp/fr0ntier
// Additional terms (AGPL-3.0 section 7): keep the "fr0ntier | By dap" attribution - see NOTICE.

package update

import (
	"regexp"
	"strconv"
	"strings"
)

var reSemver = regexp.MustCompile(`^v?(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z.-]+))?$`)

// ValidVersion reports whether v is a semantic version (with or without "v").
func ValidVersion(v string) bool { return reSemver.MatchString(v) }

// IsPrerelease reports whether v carries a pre-release suffix (1.1.0-beta.1).
func IsPrerelease(v string) bool {
	m := reSemver.FindStringSubmatch(v)
	return m != nil && m[4] != ""
}

// Compare returns -1, 0 or 1 when a is older than, equal to or newer than b,
// following semantic versioning precedence. Invalid versions sort first.
func Compare(a, b string) int {
	ma, mb := reSemver.FindStringSubmatch(a), reSemver.FindStringSubmatch(b)
	switch {
	case ma == nil && mb == nil:
		return 0
	case ma == nil:
		return -1
	case mb == nil:
		return 1
	}
	for i := 1; i <= 3; i++ {
		x, _ := strconv.Atoi(ma[i])
		y, _ := strconv.Atoi(mb[i])
		if x != y {
			return sign(x - y)
		}
	}
	pa, pb := ma[4], mb[4]
	switch {
	case pa == pb:
		return 0
	case pa == "": // a release is newer than any of its pre-releases
		return 1
	case pb == "":
		return -1
	}
	xa, xb := strings.Split(pa, "."), strings.Split(pb, ".")
	for i := 0; i < len(xa) && i < len(xb); i++ {
		na, ea := strconv.Atoi(xa[i])
		nb, eb := strconv.Atoi(xb[i])
		switch {
		case ea == nil && eb == nil:
			if na != nb {
				return sign(na - nb)
			}
		case ea == nil: // numeric identifiers sort before alphanumeric ones
			return -1
		case eb == nil:
			return 1
		default:
			if c := strings.Compare(xa[i], xb[i]); c != 0 {
				return c
			}
		}
	}
	return sign(len(xa) - len(xb))
}

func sign(n int) int {
	switch {
	case n < 0:
		return -1
	case n > 0:
		return 1
	}
	return 0
}
