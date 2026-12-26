package agentfleet

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"strings"
)

const datasetFetcherImage = "amazon/aws-cli@sha256:907b541299a1205cec6fb80ac7c4aec3c7bff7159b1cf5e2241a03fe253e60a1"

type datasetCredentials struct {
	AccessKeyID     string
	SecretAccessKey string
}

func datasetObjectURI(base, runID string) (string, error) {
	parsed, err := url.Parse(base)
	if err != nil || parsed.Scheme != "s3" || parsed.Host == "" || parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" {
		return "", errors.New("agentfleet: dataset artifact base must be a credential-free s3 URI")
	}
	return strings.TrimRight(base, "/") + "/" + runID + "/dataset.json", nil
}

func readDatasetCredentials(ctx context.Context) (datasetCredentials, error) {
	raw, err := exec.CommandContext(ctx, "kubectl", "--namespace", ExpectedNamespace, "get", "secret", "argo-workflows-s3-credentials", "-o", "json").Output()
	if err != nil {
		return datasetCredentials{}, errors.New("agentfleet: read dataset artifact credential reference")
	}
	var secret struct {
		Data map[string]string `json:"data"`
	}
	if err := json.Unmarshal(raw, &secret); err != nil {
		return datasetCredentials{}, err
	}
	var credentials datasetCredentials
	for key, target := range map[string]*string{
		"ACCESS_KEY_ID": &credentials.AccessKeyID, "ACCESS_SECRET_KEY": &credentials.SecretAccessKey,
	} {
		encoded := secret.Data[key]
		decoded, err := base64.StdEncoding.DecodeString(encoded)
		if err != nil || len(decoded) == 0 {
			return datasetCredentials{}, errors.New("agentfleet: dataset artifact credentials are incomplete")
		}
		*target = string(decoded)
	}
	return credentials, nil
}

func uploadDataset(ctx context.Context, credentials datasetCredentials, datasetPath, uri string) error {
	args := []string{
		"run", "--rm", "--network", "host",
		"-e", "AWS_ACCESS_KEY_ID", "-e", "AWS_SECRET_ACCESS_KEY", "-e", "AWS_DEFAULT_REGION=garage",
		"-v", datasetPath + ":/dataset.json:ro", "--entrypoint", "/bin/sh", datasetFetcherImage,
		"-c", `aws s3 cp /dataset.json "$1" --endpoint-url http://127.0.0.1:13900 --only-show-errors`, "sh", uri,
	}
	command := exec.CommandContext(ctx, "docker", args...)
	command.Env = append(os.Environ(),
		"AWS_ACCESS_KEY_ID="+credentials.AccessKeyID,
		"AWS_SECRET_ACCESS_KEY="+credentials.SecretAccessKey,
	)
	if output, err := command.CombinedOutput(); err != nil {
		return fmt.Errorf("agentfleet: upload dataset artifact: %w (%s)", err, bytes.TrimSpace(output))
	}
	return nil
}

func applyDatasetDeliverySecret(ctx context.Context, runID, datasetSHA256 string, credentials datasetCredentials) error {
	secret := map[string]any{
		"apiVersion": "v1",
		"kind":       "Secret",
		"metadata": map[string]any{
			"name": "agentfleet-dataset", "namespace": ExpectedNamespace,
			"labels": map[string]string{"agentfleet/run-id": runID},
		},
		"type": "Opaque",
		"stringData": map[string]string{
			"AWS_ACCESS_KEY_ID":         credentials.AccessKeyID,
			"AWS_SECRET_ACCESS_KEY":     credentials.SecretAccessKey,
			"AGENTFLEET_DATASET_SHA256": datasetSHA256,
		},
	}
	raw, err := json.Marshal(secret)
	if err != nil {
		return err
	}
	apply := exec.CommandContext(ctx, "kubectl", "apply", "-f", "-")
	apply.Stdin = bytes.NewReader(raw)
	if err := apply.Run(); err != nil {
		return fmt.Errorf("agentfleet: apply dataset delivery Secret: %w", err)
	}
	return nil
}

func (o *Orchestrator) deliverDataset(ctx context.Context, datasetPath string) error {
	uri, err := datasetObjectURI(o.opts.ExternalArtifactBase, o.opts.RunID)
	if err != nil {
		return err
	}
	credentials, err := readDatasetCredentials(ctx)
	if err != nil {
		return err
	}
	if err := uploadDataset(ctx, credentials, datasetPath, uri); err != nil {
		return err
	}
	if err := applyDatasetDeliverySecret(ctx, o.opts.RunID, o.fixture.Dataset.rawSHA256, credentials); err != nil {
		return err
	}
	info, err := os.Stat(datasetPath)
	if err != nil {
		return err
	}
	o.datasetURI = uri
	o.artifacts["dataset"] = ArtifactReference{URI: uri, SHA256: o.fixture.Dataset.rawSHA256, Bytes: info.Size()}
	return nil
}
