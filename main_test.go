package main

import (
	"reflect"
	"testing"
)

func TestExpandSuffixIgnoreCase(t *testing.T) {
	tests := []struct {
		suffix string
		want   []string
		ok     bool
	}{
		{
			suffix: "/matw",
			want:   []string{"/matw", "/maTw", "/mAtw", "/mATw", "/Matw", "/MaTw", "/MAtw", "/MATw"},
			ok:     true,
		},
		{
			suffix: "/MATW",
			want:   []string{"/matw", "/maTw", "/mAtw", "/mATw", "/Matw", "/MaTw", "/MAtw", "/MATw"},
			ok:     true,
		},
		{
			suffix: "+a1q",
			want:   []string{"+a1Q", "+A1Q"},
			ok:     true,
		},
		{
			suffix: "a",
			want:   []string{"A"},
			ok:     true,
		},
		{
			suffix: "G",
			want:   []string{"g"},
			ok:     true,
		},
		{suffix: "", ok: false},
		{suffix: "=", ok: false},
		{suffix: "==", ok: false},
		{suffix: "/matw=", ok: false},
		{suffix: "/matw==", ok: false},
		{suffix: "/matx", ok: false},
	}

	for _, tc := range tests {
		got, ok := expandSuffix(tc.suffix, true, true)
		if ok != tc.ok || !reflect.DeepEqual(got, tc.want) {
			t.Errorf("expandSuffix(%q, true, true) = (%v, %v), want (%v, %v)",
				tc.suffix, got, ok, tc.want, tc.ok)
		}
	}
}

func TestFormatCount(t *testing.T) {
	tests := []struct {
		n    float64
		want string
	}{
		{0, "0"},
		{500, "500"},
		{999, "999"},
		{999.6, "1.00 K"},
		{1_000, "1.00 K"},
		{965_000, "965.00 K"},
		{999_995, "1.00 M"},
		{26_900_000, "26.90 M"},
		{222_580_000_000, "222.58 B"},
		{1_234_567_890_000, "1.23 T"},
		{1_500_000_000_000_000, "1.50 Q"},
	}

	for _, tc := range tests {
		if got := formatCount(tc.n); got != tc.want {
			t.Errorf("formatCount(%v) = %q, want %q", tc.n, got, tc.want)
		}
	}
}
