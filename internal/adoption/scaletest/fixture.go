// Package scaletest provides deterministic, aggregate-only helpers for the
// explicitly requested adoption scale harness. It is not used by serving code.
package scaletest

// ReadAllocation describes one approved meaningful-read operation without any
// actor identifiers.
type ReadAllocation struct {
	Operation      string `json:"operation"`
	Current        int    `json:"current"`
	Previous       int    `json:"previous"`
	DistinctActors int    `json:"distinctActors"`
}

// NegativeControlAllocation describes an excluded input category.
type NegativeControlAllocation struct {
	Category string `json:"category"`
	Count    int    `json:"count"`
}

// CuratedReadSchedule returns the deterministic million-v1 operation schedule.
func CuratedReadSchedule() []ReadAllocation {
	return []ReadAllocation{
		{Operation: "listCatalog", Current: 8000, Previous: 2000, DistinctActors: 10000},
		{Operation: "getCatalogItem", Current: 4000, Previous: 1000, DistinctActors: 5000},
		{Operation: "getSourceCatalogItem", Current: 4000, Previous: 1000, DistinctActors: 5000},
		{Operation: "listTemplates", Current: 8000, Previous: 2000, DistinctActors: 10000},
		{Operation: "getTemplate", Current: 8000, Previous: 2000, DistinctActors: 10000},
		{Operation: "getSourceTemplate", Current: 8000, Previous: 2000, DistinctActors: 10000},
	}
}

// CuratedReadProfileSchedule returns the actual operation and actor counts for
// one supported profile rather than labelling smoke with million-v1 totals.
func CuratedReadProfileSchedule(profile string) []ReadAllocation {
	divisor := 1
	if profile == "smoke-v1" {
		divisor = 100
	}
	reads := CuratedReadSchedule()
	for index := range reads {
		reads[index].Current /= divisor
		reads[index].Previous /= divisor
		reads[index].DistinctActors /= divisor
	}
	return reads
}

// CuratedReadsPerActor returns the read count at each deterministic actor
// position. It exposes counts only, never synthetic subject names.
func CuratedReadsPerActor() []int {
	counts := make([]int, 10000)
	for i := range counts {
		counts[i] = 5
	}
	return counts
}

// LoginWindowAllocation returns current and previous login-event counts.
func LoginWindowAllocation() (current, previous int) { return 40000, 10000 }

// NegativeControlSchedule returns the excluded-input distribution.
func NegativeControlSchedule() []NegativeControlAllocation {
	return []NegativeControlAllocation{
		{Category: "unapproved_read_polling", Count: 2000},
		{Category: "token_refresh", Count: 2000},
		{Category: "machine_approved_read", Count: 2000},
		{Category: "impersonated_write", Count: 2000},
		{Category: "heartbeat_status_audit", Count: 2000},
	}
}
