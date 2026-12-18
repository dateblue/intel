package option

import "testing"

func TestBindAddressPrefixAndSingleHosts(t *testing.T) {
	var a BindAddress
	for _, tc := range []struct{ in, want string }{
		{"192.0.2.55/24", "192.0.2.0/24"},
		{"192.0.2.42/32", "192.0.2.42"},
		{"2001:db8::13/64", "2001:db8::/64"},
		{"2001:db8::7/128", "2001:db8::7"},
		{"192.0.2.1", "192.0.2.1"},
	} {
		if err := a.UnmarshalText([]byte(tc.in)); err != nil {
			t.Fatal(err)
		}
		out, err := a.MarshalText()
		if err != nil || string(out) != tc.want {
			t.Fatalf("%s: %s %v", tc.in, out, err)
		}
	}
	if err := a.UnmarshalText([]byte("192.0.2.1/33")); err == nil {
		t.Fatal("bad network mask")
	}
}
