package agentfleet

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// RunK6 reuses an existing flat scenario and retains native JUnit plus the
// machine summary needed for the additional p99 release assertions.
func RunK6(ctx context.Context, runner CommandRunner, templatePath, runID, scenario string, durationSeconds int, rawDir string) (map[string]RouteMetrics, error) {
	raw, err := os.ReadFile(templatePath)
	if err != nil {
		return nil, err
	}
	replacer := strings.NewReplacer(
		"${TESTRUN_NAME}", runID+"-"+scenario,
		"${SCENARIO}", scenario,
		"${RUN_ID}", runID,
		"${BASE_DOMAIN}", ExpectedIngress,
		"${KC_URL}", "https://auth-e2e.7kgroup.org",
		"${TENANT_SLUG}", "e2e-org",
		"${LOAD_DURATION}", k6Duration(durationSeconds),
		"${LOAD_RATE}", "50",
		"${LOAD_VUS}", "30",
		"${LOAD_PACE_SECONDS}", "15",
		"${LOAD_RAMP_UP}", "2m",
		"${LOAD_RAMP_DOWN}", "1m",
	)
	rendered := replacer.Replace(string(raw))
	// The additional export does not change the existing scenario or its native
	// thresholds; it only makes p99 machine-verifiable.
	rendered = strings.Replace(rendered, "  args:\n    - --tag", "  args:\n    - --summary-export=/dev/stderr\n    - --tag", 1)
	manifestPath := filepath.Join(rawDir, runID+"-"+scenario+"-testrun.yaml")
	if err := os.MkdirAll(rawDir, 0o700); err != nil {
		return nil, err
	}
	if err := os.WriteFile(manifestPath, []byte(rendered), 0o600); err != nil {
		return nil, err
	}
	suiteDir := filepath.Join(filepath.Dir(templatePath), "..")
	configArgs := []string{"--namespace", ExpectedNamespace, "create", "configmap", runID + "-" + scenario,
		"--from-file=" + scenario + ".js=" + filepath.Join(suiteDir, scenario+".js"),
		"--from-file=common.js=" + filepath.Join(suiteDir, "common.js"),
		"--from-file=k6-summary.js=" + filepath.Join(suiteDir, "k6-summary.js"),
		"--dry-run=client", "-o", "yaml"}
	configYAML, err := exec.CommandContext(ctx, "kubectl", configArgs...).Output()
	if err != nil {
		return nil, fmt.Errorf("agentfleet: build k6 ConfigMap: %w", err)
	}
	applyConfig := exec.CommandContext(ctx, "kubectl", "apply", "-f", "-")
	applyConfig.Stdin = bytes.NewReader(configYAML)
	if output, err := applyConfig.CombinedOutput(); err != nil {
		return nil, fmt.Errorf("agentfleet: apply k6 ConfigMap: %w (%s)", err, bytes.TrimSpace(output))
	}
	if err := exec.CommandContext(ctx, "kubectl", "--namespace", ExpectedNamespace, "label", "configmap", runID+"-"+scenario, "agentfleet/run-id="+runID, "--overwrite").Run(); err != nil {
		return nil, err
	}
	apply := exec.CommandContext(ctx, "kubectl", "apply", "-f", manifestPath)
	apply.Stdin = strings.NewReader(rendered)
	if output, err := apply.CombinedOutput(); err != nil {
		return nil, fmt.Errorf("agentfleet: k6 apply failed: %w (%s)", err, bytes.TrimSpace(output))
	}
	// Native k6 thresholds still determine TestRun success; machine extraction
	// supplies the additional release p99/route-class data.
	if _, err := runner.Run(ctx, "kubectl", "--namespace", ExpectedNamespace, "wait", "--for=jsonpath={.status.stage}=finished", "testrun/"+runID+"-"+scenario, "--timeout="+k6Timeout(durationSeconds)); err != nil {
		return nil, err
	}
	logs, err := runner.Run(ctx, "kubectl", "--namespace", ExpectedNamespace, "logs", "-l", "job-name="+runID+"-"+scenario+"-1", "--tail=-1")
	if err != nil {
		return nil, err
	}
	if err := os.WriteFile(filepath.Join(rawDir, runID+"-"+scenario+"-k6.log"), []byte(logs), 0o600); err != nil {
		return nil, err
	}
	metrics, err := ParseK6Summary([]byte(logs))
	if err != nil {
		return nil, err
	}
	if strings.Contains(logs, "<failure") {
		return metrics, errors.New("agentfleet: native k6 threshold failure")
	}
	return metrics, nil
}

func apiReadMetrics(metrics map[string]RouteMetrics, scenario string) (map[string]RouteMetrics, error) {
	route := ""
	switch scenario {
	case "permissions-cache":
		route = "me-permissions"
	case "provisioning-outbox":
		route = "tenant-readback"
	case "login-storm":
		return map[string]RouteMetrics{}, nil
	default:
		return nil, fmt.Errorf("agentfleet: unsupported k6 scenario %q", scenario)
	}
	metric, ok := metrics[route]
	if !ok {
		return nil, fmt.Errorf("agentfleet: k6 scenario %s is missing API read route %s", scenario, route)
	}
	return map[string]RouteMetrics{route: metric}, nil
}

// ParseK6Summary accepts k6's summary-export JSON from logs and ignores the
// surrounding human/JUnit output. Missing machine data is an error.
func ParseK6Summary(raw []byte) (map[string]RouteMetrics, error) {
	start := bytes.Index(raw, []byte(`{"metrics"`))
	if start < 0 {
		return nil, errors.New("agentfleet: k6 summary-export JSON is missing")
	}
	object, err := firstJSONObject(raw[start:])
	if err != nil {
		return nil, err
	}
	var summary struct {
		Metrics map[string]struct {
			Values map[string]float64 `json:"values"`
		} `json:"metrics"`
	}
	if err := json.Unmarshal(object, &summary); err != nil {
		return nil, err
	}
	out := map[string]RouteMetrics{}
	for name, metric := range summary.Metrics {
		route := routeName(name)
		if strings.HasPrefix(name, "http_req_failed") {
			current := out[route]
			current.FailureRate = metric.Values["rate"]
			out[route] = current
			continue
		}
		if !strings.HasPrefix(name, "http_req_duration") && name != "tenant_visible_seconds" {
			continue
		}
		current := out[route]
		current.P50MS = metric.Values["p(50)"]
		current.P95MS = metric.Values["p(95)"]
		current.P99MS = metric.Values["p(99)"]
		out[route] = current
	}
	if len(out) == 0 {
		return nil, errors.New("agentfleet: k6 summary contains no API metrics")
	}
	return out, nil
}

func routeName(metric string) string {
	if idx := strings.Index(metric, "endpoint:"); idx >= 0 {
		return strings.TrimSuffix(strings.TrimPrefix(metric[idx:], "endpoint:"), "}")
	}
	return metric
}

func firstJSONObject(raw []byte) ([]byte, error) {
	depth := 0
	inString, escaped := false, false
	for i, b := range raw {
		if inString {
			if escaped {
				escaped = false
				continue
			}
			switch b {
			case '\\':
				escaped = true
			case '"':
				inString = false
			}
			continue
		}
		switch b {
		case '"':
			inString = true
		case '{':
			depth++
		case '}':
			depth--
			if depth == 0 {
				return raw[:i+1], nil
			}
			if depth < 0 {
				return nil, errors.New("agentfleet: invalid summary JSON")
			}
		}
	}
	return nil, errors.New("agentfleet: truncated summary JSON")
}

func k6Duration(seconds int) string {
	if seconds%60 == 0 {
		return strconv.Itoa(seconds/60) + "m"
	}
	return strconv.Itoa(seconds) + "s"
}

func k6Timeout(seconds int) string {
	return time.Duration(seconds + 120).String()
}
