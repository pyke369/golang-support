package ustr

import "testing"

func TestIntPadding(t *testing.T) {
	for _, tc := range []struct {
		n, width, pad int
		want          string
	}{
		{-42, 6, '*', "-***42"},
		{-42, 6, '0', "-00042"},
		{-42, 6, 0, "-00042"},
		{-42, 6, ' ', "   -42"},
		{42, 6, '*', "****42"},
		{-42, 3, '*', "-42"},
		{-42, -6, '*', "-42   "},
	} {
		if got := Int(tc.n, tc.width, tc.pad); got != tc.want {
			t.Errorf("Int(%d, %d, %q) = %q, want %q", tc.n, tc.width, rune(tc.pad), got, tc.want)
		}
	}
}
