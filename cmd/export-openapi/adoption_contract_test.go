package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestAdoptionAnalyticsRESTContract(t *testing.T) {
	api := buildAPI()
	operations := operationSet(api)
	present := make(map[string]bool, len(operations))
	for _, operation := range operations {
		present[operation] = true
	}
	required := []string{
		"GET /api/v1/tenants/{org}/adoption",
		"GET /api/v1/tenants/{org}/adoption/dora",
		"POST /api/v1/tenants/{org}/adoption/activity-events/login",
		"GET /api/v1/platform/adoption",
		"GET /api/v1/platform/adoption/organizations",
		"GET /api/v1/platform/adoption/dora",
		"POST /api/v1/tenants/{org}/rice-proposals",
		"GET /api/v1/tenants/{org}/rice-proposals",
		"GET /api/v1/tenants/{org}/rice-proposals/{id}",
		"PATCH /api/v1/tenants/{org}/rice-proposals/{id}",
		"PUT /api/v1/tenants/{org}/rice-proposals/{id}/reach",
		"PUT /api/v1/tenants/{org}/rice-proposals/{id}/scores",
		"POST /api/v1/tenants/{org}/rice-proposals/{id}/finalize",
		"GET /api/v1/tenants/{org}/rice-proposals/{id}/revisions",
		"POST /api/v1/platform/rice-proposals",
		"GET /api/v1/platform/rice-proposals",
		"GET /api/v1/platform/rice-proposals/{id}",
		"PATCH /api/v1/platform/rice-proposals/{id}",
		"PUT /api/v1/platform/rice-proposals/{id}/reach",
		"PUT /api/v1/platform/rice-proposals/{id}/scores",
		"POST /api/v1/platform/rice-proposals/{id}/finalize",
		"GET /api/v1/platform/rice-proposals/{id}/revisions",
	}
	for _, operation := range required {
		if !present[operation] {
			t.Errorf("OpenAPI is missing %s", operation)
		}
	}
	var output bytes.Buffer
	if err := run(&output); err != nil {
		t.Fatal(err)
	}
	for _, forbidden := range []string{"actorSubject", "actor_subject", "actorClass", "activityTimeline", "userTimeline", "auditPayload"} {
		if strings.Contains(output.String(), forbidden) {
			t.Errorf("OpenAPI exposes internal analytics field %q", forbidden)
		}
	}
	for _, required := range []string{"absoluteChangePercentagePoints", "previousRate", "sourceQueryVersion", "smallCohort"} {
		if !strings.Contains(output.String(), required) {
			t.Errorf("OpenAPI is missing analytics contract field %q", required)
		}
	}
}
