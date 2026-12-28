package authz

import "testing"

func TestAuthorizationModelReleaseForVersion(t *testing.T) {
	for _, test := range []struct {
		name    string
		version string
		prefix  string
	}{
		{name: "v1", version: ModelV1Version, prefix: modelVersionPrefix},
		{name: "v2", version: ModelV2Version, prefix: modelV2VersionPrefix},
	} {
		t.Run(test.name, func(t *testing.T) {
			release, err := authorizationModelReleaseForVersion(test.version)
			if err != nil {
				t.Fatal(err)
			}
			if release.version != test.version || release.prefix != test.prefix {
				t.Fatalf("release = %+v, want version %q prefix %q", release, test.version, test.prefix)
			}
			if err := release.validate(); err != nil {
				t.Fatalf("release pin validation: %v", err)
			}
			model, err := release.model()
			if err != nil {
				t.Fatal(err)
			}
			digest, err := modelContentDigest(model)
			if err != nil {
				t.Fatal(err)
			}
			if release.version != release.prefix+digest {
				t.Fatalf("release version %q does not match model digest %q", release.version, release.prefix+digest)
			}
		})
	}
	for _, version := range []string{"", "unknown", "v2-sha256-unknown"} {
		t.Run("reject-"+version, func(t *testing.T) {
			if _, err := authorizationModelReleaseForVersion(version); err == nil {
				t.Fatalf("unknown release %q unexpectedly resolved", version)
			}
		})
	}
}
