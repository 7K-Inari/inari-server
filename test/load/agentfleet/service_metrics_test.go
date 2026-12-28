package agentfleet

import (
	"fmt"
	"reflect"
	"strings"
	"testing"
)

func serviceHistogramText(name string, buckets []float64) string {
	var body strings.Builder
	fmt.Fprintf(&body, "# HELP %s canonical test histogram\n# TYPE %s histogram\n", name, name)
	for _, boundary := range buckets {
		fmt.Fprintf(&body, "%s_bucket{service_name=\"inari-server\",service_instance_id=\"pod-a\",result=\"success\",le=\"%v\"} 1\n", name, boundary)
	}
	fmt.Fprintf(&body, "%s_bucket{service_name=\"inari-server\",service_instance_id=\"pod-a\",result=\"success\",le=\"+Inf\"} 1\n%s_sum{service_name=\"inari-server\",service_instance_id=\"pod-a\",result=\"success\"} 0.1\n%s_count{service_name=\"inari-server\",service_instance_id=\"pod-a\",result=\"success\"} 1\n", name, name, name)
	return body.String()
}

func validServiceScrape() string {
	return `# HELP inari_agent_sessions_active global sessions
# TYPE inari_agent_sessions_active gauge
inari_agent_sessions_active{service_name="inari-server",service_version="test",service_instance_id="pod-a",deployment_environment_name="ci"} 7
# HELP inari_agent_sessions_local local sessions
# TYPE inari_agent_sessions_local gauge
inari_agent_sessions_local{service_name="inari-server",service_version="test",service_instance_id="pod-a",deployment_environment_name="ci"} 0
` + serviceHistogramText("inari_agent_command_roundtrip_duration_seconds", commandACKSecondsV1) +
		serviceHistogramText("inari_agent_sync_duration_seconds", syncSecondsV1) +
		serviceHistogramText("inari_agent_session_ownership_convergence_duration_seconds", eventDeliverySecondsV1)
}

var commandACKSecondsV1 = []float64{0.05, 0.1, 0.25, 0.5, 1, 2, 5, 10, 30, 60}
var syncSecondsV1 = []float64{0.5, 1, 5, 10, 30, 60, 120, 180, 300, 600}
var eventDeliverySecondsV1 = []float64{0.01, 0.05, 0.1, 0.5, 1, 2, 5, 10, 30, 60, 300}

func TestServiceMetricScrapeValidatesTypesBucketsAndIdentity(t *testing.T) {
	evidence, err := parseServiceMetricScrape("server-a", strings.NewReader(validServiceScrape()))
	if err != nil {
		t.Fatal(err)
	}
	if evidence.GlobalSessions == nil || *evidence.GlobalSessions != 7 || evidence.LocalSessions == nil || *evidence.LocalSessions != 0 {
		t.Fatalf("session evidence = %+v, want global=7 and explicit local=0", evidence)
	}
	if evidence.ResourceIdentity["service_name"] != "inari-server" || evidence.ResourceIdentity["service_instance_id"] != "pod-a" {
		t.Fatalf("resource identity = %v", evidence.ResourceIdentity)
	}
	if len(evidence.Histograms) != 3 || evidence.OwnershipSamples != 1 {
		t.Fatalf("histogram/ownership evidence = %+v/%d", evidence.Histograms, evidence.OwnershipSamples)
	}
	for name, want := range map[string][]float64{
		"inari_agent_command_roundtrip_duration_seconds":             commandACKSecondsV1,
		"inari_agent_sync_duration_seconds":                          syncSecondsV1,
		"inari_agent_session_ownership_convergence_duration_seconds": eventDeliverySecondsV1,
	} {
		if got := evidence.Histograms[name].Buckets; !reflect.DeepEqual(got, want) {
			t.Errorf("%s buckets = %v, want %v", name, got, want)
		}
	}
}

func TestServiceMetricScrapeRejectsWrongTypesBucketsAndIdentityLabels(t *testing.T) {
	for _, tc := range []struct {
		name string
		body string
	}{
		{name: "identity label", body: strings.Replace(validServiceScrape(), `result="success"`, `cluster_id="raw-cluster"`, 1)},
		{name: "wrong global type", body: strings.Replace(validServiceScrape(), "# TYPE inari_agent_sessions_active gauge", "# TYPE inari_agent_sessions_active counter", 1)},
		{name: "wrong bucket", body: strings.Replace(validServiceScrape(), `le="60"`, `le="61"`, 1)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := parseServiceMetricScrape("server-a", strings.NewReader(tc.body)); err == nil {
				t.Fatal("invalid service scrape passed")
			}
		})
	}
}

func TestDirectedMetricsAddressesAreFixedLoopbackOnly(t *testing.T) {
	for endpointID, want := range map[string]string{"server-a": "127.0.0.1:18501", "server-b": "127.0.0.1:18502"} {
		address, ok := directedMetricsAddress(endpointID)
		if !ok || address != want {
			t.Errorf("directedMetricsAddress(%s) = %s/%v, want %s", endpointID, address, ok, want)
		}
		if _, err := scrapeDirectedServiceMetrics(t.Context(), nil, endpointID, "127.0.0.1:1"); err == nil {
			t.Errorf("%s accepted a non-allowlisted scrape address", endpointID)
		}
	}
	if _, ok := directedMetricsAddress("server-c"); ok {
		t.Fatal("unexpected third metrics endpoint")
	}
}

func TestDirectedServiceEvidenceUsesMaxNotSumAndKeepsLocalDiagnostic(t *testing.T) {
	globalA, globalB, localA, localB := 7.0, 7.0, 0.0, 1.0
	evidence := summarizeDirectedServiceMetrics([]ServiceEndpointEvidence{
		{EndpointID: "server-a", GlobalSessions: &globalA, LocalSessions: &localA, OwnershipSamples: 1},
		{EndpointID: "server-b", GlobalSessions: &globalB, LocalSessions: &localB},
	}, 7)
	if evidence.MaxGlobalSessions != 7 || !evidence.GlobalMatchesDB || !evidence.GlobalValuesAgree {
		t.Fatalf("global evidence = %+v, want max=7 matching both pods and DB", evidence)
	}
	if evidence.MaxGlobalSessions == 14 {
		t.Fatal("pod-local global snapshots were summed")
	}
	if !evidence.StaleLocalDrained || !evidence.OwnershipObserved {
		t.Fatalf("directed diagnostic evidence = %+v", evidence)
	}
}

func TestDirectedServiceEvidenceDoesNotTreatMissingGlobalAsZero(t *testing.T) {
	localA, localB := 0.0, 1.0
	evidence := summarizeDirectedServiceMetrics([]ServiceEndpointEvidence{
		{EndpointID: "server-a", LocalSessions: &localA},
		{EndpointID: "server-b", LocalSessions: &localB},
	}, 0)
	if evidence.GlobalMatchesDB || evidence.GlobalValuesAgree || evidence.MaxGlobalSessions != 0 {
		t.Fatalf("missing global samples became a healthy zero: %+v", evidence)
	}
}
