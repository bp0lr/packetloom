package config

import "testing"

func FuzzAuthHeaders(f *testing.F) {
	for _, seed := range []string{
		"Bearer token",
		"Basic dXNlcjpwYXNz",
		"basic !!!",
		"",
		"Bearer " + "a",
	} {
		f.Add(seed)
	}
	auth, err := buildAuthenticatorWithKey(&Config{}, nil)
	if err != nil {
		f.Fatal(err)
	}
	f.Fuzz(func(t *testing.T, header string) {
		_, _ = auth.AuthenticateBearer(header)
		_, _ = auth.AuthenticateProxy(header)
		_, _ = auth.AuthenticateBasic(header)
		_ = basicUsername(header)
	})
}
