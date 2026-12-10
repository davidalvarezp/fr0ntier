// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 dap <mail@davidalvarezp.com> - https://github.com/davidalvarezp/fr0ntier
// Additional terms (AGPL-3.0 section 7): keep the "fr0ntier | By dap" attribution - see NOTICE.

package update

import "testing"

func TestCompare(t *testing.T) {
	order := []string{"0.1.0-beta.1", "1.0.1", "1.0.2-beta", "1.0.2-beta.1", "1.0.2-beta.2", "1.0.2-beta.11", "1.0.2-rc.1", "1.0.2", "v1.0.10", "1.1.0", "2.0.0"}
	for i := range order {
		for j := range order {
			want := sign(i - j)
			if got := Compare(order[i], order[j]); got != want {
				t.Errorf("Compare(%s, %s) = %d, want %d", order[i], order[j], got, want)
			}
		}
	}
	if Compare("dev", "1.0.0") != -1 || Compare("1.0.0", "garbage") != 1 {
		t.Error("invalid versions must sort first")
	}
	if !IsPrerelease("1.1.0-beta.1") || IsPrerelease("1.1.0") || ValidVersion("1.0") {
		t.Error("prerelease / validity detection")
	}
}
