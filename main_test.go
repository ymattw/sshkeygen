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
