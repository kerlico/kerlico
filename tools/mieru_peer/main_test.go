package main

import "testing"

func TestUDPSourceMatches(t *testing.T) {
	for _, tc := range []struct {
		target, source string
		want           bool
	}{
		{"127.0.0.1:80", "127.0.0.1:80", true},
		{"[::1]:80", "[::1]:80", true},
		{"localhost:80", "localhost:80", true},
		{"localhost:80", "[::1]:80", true},
		{"localhost:80", "127.0.0.1:80", true},
		{"localhost:80", "127.0.0.2:80", false},
		{"127.0.0.1:80", "[::1]:80", false},
		{"[::1]:80", "[::1]:81", false},
		{"localhost:80", "", false},
	} {
		if got := udpSourceMatches(tc.target, tc.source); got != tc.want {
			t.Errorf("udpSourceMatches(%q, %q) = %v, want %v", tc.target, tc.source, got, tc.want)
		}
	}
}
