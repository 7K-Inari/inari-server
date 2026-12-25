package agentfleet

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"time"
)

type DirectedRunInputs struct {
	DatasetPath     string
	IdentitiesPath  string
	EndpointAPath   string
	EndpointBPath   string
	DatasetSHA256   string
	EndpointA       DirectedEndpoint
	EndpointB       DirectedEndpoint
	FilteredFixture *FleetFixture
}

func filterDirectedFixture(full *FleetFixture, clusterID string) (*FleetFixture, error) {
	if full == nil || len(full.Dataset.Agents) != 100 || len(full.Clusters) != 100 || len(full.Instances) != 5000 {
		return nil, errors.New("agentfleet: directed stream requires the full release fixture")
	}
	filtered := *full
	filtered.Clusters = nil
	filtered.Instances = nil
	for _, cluster := range full.Clusters {
		if cluster.ID == clusterID {
			filtered.Clusters = append(filtered.Clusters, cluster)
		}
	}
	for _, instance := range full.Instances {
		if instance.ClusterID == clusterID {
			filtered.Instances = append(filtered.Instances, instance)
		}
	}
	if len(filtered.Clusters) != 1 || len(filtered.Instances) != 50 {
		return nil, errors.New("agentfleet: directed fixture must contain one cluster and 50 instances")
	}
	return &filtered, nil
}

func writeDirectedMapping(path string, endpoint DirectedEndpoint) (DirectedEndpoint, error) {
	raw, err := json.Marshal(endpoint)
	if err != nil {
		return DirectedEndpoint{}, err
	}
	digest := sha256.Sum256(raw)
	endpoint.RawSHA256 = hex.EncodeToString(digest[:])
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return DirectedEndpoint{}, err
	}
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		return DirectedEndpoint{}, err
	}
	return endpoint, nil
}

func PrepareDirectedRunInputs(workdir string, full *FleetFixture, identities []Identity, bindingA, bindingB DirectedPodBinding, targetSHA, targetDigest string, expiresAt time.Time) (*DirectedRunInputs, error) {
	if len(identities) != 1 {
		return nil, errors.New("agentfleet: directed stream requires exactly one mounted identity")
	}
	identity := identities[0]
	filtered, err := filterDirectedFixture(full, identity.ClusterID)
	if err != nil {
		return nil, err
	}
	if identity.ControlPlane != "https://"+ExpectedIngress || identity.ClientSecret == "" || identity.ClientID == "" || identity.TokenURL == "" {
		return nil, errors.New("agentfleet: directed identity must retain its public ingress and complete credentials")
	}
	if err := ValidateDirectedBindingPair(bindingA, bindingB); err != nil {
		return nil, err
	}
	datasetPath := filepath.Join(workdir, "dataset.json")
	if err := WritePrivateJSON(datasetPath, full.Dataset); err != nil {
		return nil, err
	}
	rawDataset, err := os.ReadFile(datasetPath)
	if err != nil {
		return nil, err
	}
	datasetDigest := sha256.Sum256(rawDataset)
	datasetSHA := hex.EncodeToString(datasetDigest[:])
	identityPath := filepath.Join(workdir, "identity.json")
	if err := WritePrivateJSON(identityPath, []Identity{identity}); err != nil {
		return nil, err
	}
	base := DirectedEndpoint{
		SchemaVersion: DirectedEndpointSchema, Purpose: DirectedEndpointPurpose,
		RunID: full.Dataset.RunID, DatasetSHA256: datasetSHA, ShapeSHA256: full.Dataset.ShapeSHA256,
		TargetSHA: targetSHA, TargetImageDigest: targetDigest,
		Namespace: ExpectedNamespace, PublicControlPlane: "https://" + ExpectedIngress,
		ClusterID: identity.ClusterID, ShardIndex: 0, ShardCount: 100, ExpiresAt: expiresAt,
	}
	a := base
	a.EndpointID = "server-a"
	a.Address = "http://127.0.0.1:18301"
	a.ControlAddress = "127.0.0.1:18401"
	a.TargetRefSHA256 = bindingA.TargetRefSHA256
	b := base
	b.EndpointID = "server-b"
	b.Address = "http://127.0.0.1:18302"
	b.ControlAddress = "127.0.0.1:18402"
	b.TargetRefSHA256 = bindingB.TargetRefSHA256
	aPath := filepath.Join(workdir, "server-a.json")
	bPath := filepath.Join(workdir, "server-b.json")
	if a, err = writeDirectedMapping(aPath, a); err != nil {
		return nil, err
	}
	if b, err = writeDirectedMapping(bPath, b); err != nil {
		return nil, err
	}
	if err := ValidateDirectedEndpointPair(a, b, time.Now().UTC()); err != nil {
		return nil, err
	}
	return &DirectedRunInputs{
		DatasetPath: datasetPath, IdentitiesPath: identityPath,
		EndpointAPath: aPath, EndpointBPath: bPath, DatasetSHA256: datasetSHA,
		EndpointA: a, EndpointB: b, FilteredFixture: filtered,
	}, nil
}

func (i *DirectedRunInputs) mappingDigests() map[string]string {
	return map[string]string{"server-a": i.EndpointA.RawSHA256, "server-b": i.EndpointB.RawSHA256}
}

func (i *DirectedRunInputs) shapeDigest() string {
	return strings.ToLower(i.EndpointA.ShapeSHA256)
}
