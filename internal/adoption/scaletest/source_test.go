package scaletest

import (
	"testing"
	"time"
)

func TestMillionSourceGeneratorExactShape(t *testing.T) {
	profile := MillionProfile()
	asOf := time.Date(2027, time.January, 1, 10, 0, 0, 0, time.UTC)
	generator := NewSourceGenerator(profile, asOf)
	kindCounts := [KindCount]int{}
	orgCounts := [100]int{}
	arrivals := map[string]int{}
	arrivalBuckets := [10]int{}
	currentActors := map[int]bool{}
	currentPairs := map[[2]int]bool{}
	cohortUsers := map[int]map[int]bool{}
	currentClusters := map[int]bool{}
	total := 0
	for generator.Next() {
		record := generator.Record()
		if record.Index != total {
			t.Fatalf("record index = %d, want %d", record.Index, total)
		}
		total++
		kindCounts[record.Kind]++
		orgCounts[record.Org]++
		arrivals[record.Arrival]++
		if record.Arrival == "arriving" {
			arrivalBuckets[record.ArrivalBucket]++
		}
		category := record.Index % 100
		if category < 55 {
			if record.Kind == KindGeneral || record.Kind == KindApprovals {
				currentActors[record.Actor] = true
				currentPairs[[2]int{record.Org, record.Actor}] = true
				if record.Org >= 96 {
					if cohortUsers[record.Org] == nil {
						cohortUsers[record.Org] = map[int]bool{}
					}
					cohortUsers[record.Org][record.Actor] = true
				}
			}
			if record.Kind == KindDeployments && record.Cluster >= 0 {
				currentClusters[record.Cluster] = true
			}
		}
	}
	if total != 1000000 {
		t.Fatalf("total = %d, want 1000000", total)
	}
	if kindCounts != profile.KindTotals {
		t.Errorf("kind counts = %v, want %v", kindCounts, profile.KindTotals)
	}
	if orgCounts != profile.OrgQuotas {
		t.Errorf("organization quotas differ: got %v want %v", orgCounts, profile.OrgQuotas)
	}
	if arrivals["initial"] != 950000 || arrivals["late"] != 30000 || arrivals["arriving"] != 20000 {
		t.Errorf("arrivals = %v, want initial/late/arriving 950000/30000/20000", arrivals)
	}
	for bucket, count := range arrivalBuckets {
		if count != 2000 {
			t.Errorf("arrival bucket %d = %d, want 2000", bucket, count)
		}
	}
	if len(currentActors) != 10000 || len(currentPairs) != 13000 {
		t.Errorf("current actors/pairs = %d/%d, want 10000/13000", len(currentActors), len(currentPairs))
	}
	for org, want := range map[int]int{96: 0, 97: 1, 98: 4, 99: 5} {
		if len(cohortUsers[org]) != want {
			t.Errorf("cohort org %d users = %d, want %d", org, len(cohortUsers[org]), want)
		}
	}
	if len(currentClusters) != 200 {
		t.Errorf("current managed clusters = %d, want 200", len(currentClusters))
	}
}

func TestOutboxReplayWindowSelectsExactManifestFacts(t *testing.T) {
	asOf := time.Date(2027, time.January, 15, 12, 0, 0, 0, time.UTC)
	for _, test := range []struct {
		profile Profile
		want    int
	}{{profile: MillionProfile(), want: 20000}, {profile: SmokeProfile(), want: 200}} {
		from, to, count := OutboxReplayWindow(test.profile, asOf)
		if count != test.want {
			t.Fatalf("%s manifest replay rows = %d, want %d", test.profile.Name, count, test.want)
		}
		generator := NewSourceGenerator(test.profile, asOf)
		selected := 0
		for generator.Next() {
			record := generator.Record()
			if record.Kind == KindDeployments && record.Arrival == "initial" && !record.OccurredAt.Before(from) && record.OccurredAt.Before(to) {
				selected++
			}
		}
		if selected != test.want || OutboxReplayCount(test.profile, asOf) != test.want {
			t.Fatalf("%s selected outbox rows = %d, want %d", test.profile.Name, selected, test.want)
		}
	}
}

func TestManifestHashIsDeterministicAndProfileSpecific(t *testing.T) {
	asOf := time.Date(2027, time.January, 1, 10, 0, 0, 0, time.UTC)
	first, err := ManifestHash(SmokeProfile(), asOf)
	if err != nil {
		t.Fatal(err)
	}
	second, err := ManifestHash(SmokeProfile(), asOf)
	if err != nil {
		t.Fatal(err)
	}
	other, err := ManifestHash(SmokeProfile(), asOf.Add(5*time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if len(first) != 64 || first != second || first == other {
		t.Errorf("hashes first=%q second=%q other=%q", first, second, other)
	}
}
