package config

import (
	"strings"
	"testing"
)

func TestParse_RejectsAuthURLCredentialsAndBadHeaderNames(t *testing.T) {
	cases := []struct {
		name string
		yaml string
		want string
	}{
		{
			name: "issuer with credentials",
			yaml: "version: \"1\"\nconnections:\n  a:\n    kind: openapi\n    url: https://api.example.com\n    auth:\n      type: oauth2\n      issuer: https://user:secret@auth.example.com\n",
			want: "issuer must not embed credentials",
		},
		{
			name: "client_metadata_url with credentials",
			yaml: "version: \"1\"\nconnections:\n  a:\n    kind: openapi\n    url: https://api.example.com\n    auth:\n      type: oauth2\n      client_metadata_url: https://user:secret@example.com/meta.json\n",
			want: "client_metadata_url must not embed credentials",
		},
		{
			name: "resource with credentials",
			yaml: "version: \"1\"\nconnections:\n  a:\n    kind: openapi\n    url: https://api.example.com\n    auth:\n      type: oauth2\n      resource: https://user:secret@api.example.com\n",
			want: "resource must not embed credentials",
		},
		{
			name: "invalid header name",
			yaml: "version: \"1\"\nconnections:\n  a:\n    kind: openapi\n    url: https://api.example.com\n    auth:\n      type: api_key\n      api_key_in: header\n      api_key_name: \"Bad Header:\"\n",
			want: "invalid api_key_name header",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Parse([]byte(tc.yaml))
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want substring %q", err, tc.want)
			}
		})
	}
}
