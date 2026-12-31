package authz

import "testing"

func TestAuthorizationModelReleaseForVersion(t *testing.T) {
	release, err := authorizationModelReleaseForVersion(ModelV2Version)
	if err != nil {
		t.Fatal(err)
	}
	if release.version != ModelV2Version || release.prefix != modelV2VersionPrefix {
		t.Fatalf("release = %+v", release)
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
	for _, version := range []string{"", "unknown", "v1-sha256-557d0654c5f62630c7221ac48ed3ed6089d46b260702ac39d3ab6ce76b952752", "v2-sha256-unknown"} {
		t.Run("reject-"+version, func(t *testing.T) {
			if _, err := authorizationModelReleaseForVersion(version); err == nil {
				t.Fatalf("unsupported release %q unexpectedly resolved", version)
			}
		})
	}
}
