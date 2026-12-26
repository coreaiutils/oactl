package vault

import "testing"

func TestProperty_IsNotFoundMessage(t *testing.T) {
	shouldMatch := []string{
		`opq: secret "oactl.demo.access_token" not found`,
		`secret not found`,
		`ERROR: Secret "foo" Not Found; run opq list`,
	}
	for _, msg := range shouldMatch {
		if !IsNotFoundMessage(msg) {
			t.Errorf("IsNotFoundMessage(%q) = false, want true", msg)
		}
	}

	mustNotMatch := []string{
		`opq: command not found`,
		`sh: 1: opq: not found`,
		`dial tcp 127.0.0.1:8200: connect: connection refused`,
		`file not found: /tmp/foo`,
		`HTTP 404 Not Found`,
		`unsecret not found`,
	}
	for _, msg := range mustNotMatch {
		if IsNotFoundMessage(msg) {
			t.Errorf("IsNotFoundMessage(%q) = true, want false", msg)
		}
	}
}
