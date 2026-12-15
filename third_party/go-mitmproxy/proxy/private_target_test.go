package proxy

import "testing"

func TestSniOrHostUsesDestinationWithoutSNI(t *testing.T) {
	cases := map[[2]string]string{
		{"", "192.168.0.176:443"}:      "192.168.0.176",
		{"example.com", "1.2.3.4:443"}: "example.com",
		{"", ""}:                       "",
		{"", "[fd00::1]:8443"}:         "fd00::1",
	}
	for in, want := range cases {
		if got := sniOrHost(in[0], in[1]); got != want {
			t.Fatalf("sniOrHost(%q,%q)=%q, want %q", in[0], in[1], got, want)
		}
	}
}

func TestPrivateTargetOnlyLAN(t *testing.T) {
	for addr, want := range map[string]bool{
		"192.168.0.176:443": true, "10.0.0.5:443": true, "127.0.0.1:8443": true,
		"169.254.1.1:443": true, "8.8.8.8:443": false, "example.com:443": false,
	} {
		if got := privateTarget(&ServerConn{Address: addr}); got != want {
			t.Fatalf("privateTarget(%s)=%v, want %v", addr, got, want)
		}
	}
}
