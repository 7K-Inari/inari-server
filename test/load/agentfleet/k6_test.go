package agentfleet

import "testing"

func TestParseK6SummaryIncludesP99AndRouteFailures(t *testing.T) {
	raw := []byte("human summary\n" + `{"metrics":{"http_req_duration{endpoint:me-permissions}":{"values":{"p(50)":10,"p(95)":20,"p(99)":30}},"http_req_failed{endpoint:me-permissions}":{"values":{"rate":0.02}},"iterations":{"values":{"count":3}}}}` + "\n---K6-JUNIT---")
	metrics, err := ParseK6Summary(raw)
	if err != nil {
		t.Fatal(err)
	}
	route := metrics["me-permissions"]
	if route.P95MS != 20 || route.P99MS != 30 || route.FailureRate != 0.02 {
		t.Fatalf("incomplete route metrics: %+v", route)
	}
	if _, err := ParseK6Summary([]byte("no machine summary")); err == nil {
		t.Fatal("missing machine summary passed")
	}
	read, err := apiReadMetrics(metrics, "permissions-cache")
	if err != nil || len(read) != 1 || read["me-permissions"].P99MS != 30 {
		t.Fatalf("API read projection = %+v, err=%v", read, err)
	}
	if _, err := apiReadMetrics(metrics, "provisioning-outbox"); err == nil {
		t.Fatal("missing scenario-specific API read route passed")
	}
}
