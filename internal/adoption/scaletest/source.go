package scaletest

import (
	"crypto/sha256"
	"fmt"
	"sort"
	"time"
)

const (
	KindGeneral = iota
	KindApprovals
	KindDeployments
	KindFleetRollouts
	KindCount
)

const RICEOrgID = "org:scale-050"

type Profile struct {
	Name       string
	Divisor    int
	Total      int
	OrgQuotas  [100]int
	KindTotals [KindCount]int
	Duplicates int
	Unknown    int
	Narrow     int
	Negative   int
}

func MillionProfile() Profile { return profile("million-v1", 1) }
func SmokeProfile() Profile   { return profile("smoke-v1", 100) }

func profile(name string, divisor int) Profile {
	profile := Profile{Name: name, Divisor: divisor, Total: 1000000 / divisor,
		KindTotals: [KindCount]int{600000 / divisor, 100000 / divisor, 200000 / divisor, 100000 / divisor},
		Duplicates: 50000 / divisor, Unknown: 10000 / divisor, Narrow: 100000 / divisor, Negative: 10000 / divisor}
	for org := 0; org < 100; org++ {
		switch {
		case org >= 50 && org < 70:
			profile.OrgQuotas[org] = 20000 / divisor
		case org < 80:
			profile.OrgQuotas[org] = 9000 / divisor
		case org < 96:
			profile.OrgQuotas[org] = 3500 / divisor
		default:
			profile.OrgQuotas[org] = 1000 / divisor
		}
	}
	return profile
}

func OrgID(org int) string          { return fmt.Sprintf("org:scale-%03d", org) }
func OrgSlug(org int) string        { return fmt.Sprintf("scale-%03d", org) }
func ActorSubject(actor int) string { return fmt.Sprintf("actor-%05d", actor) }
func ClusterID(cluster int) string  { return fmt.Sprintf("scale-cluster-%03d", cluster) }
func HomeOrgForActor(actor int) int {
	switch {
	case actor >= 0 && actor < 630:
		return actor / 105
	case actor >= 630 && actor < 9990:
		return 6 + (actor-630)/104
	case actor == 9990:
		return 97
	case actor >= 9991 && actor <= 9994:
		return 98
	case actor >= 9995 && actor <= 9999:
		return 99
	default:
		return -1
	}
}

type SourceRecord struct {
	Index         int
	Org           int
	Kind          int
	Actor         int
	Cluster       int
	OccurredAt    time.Time
	Arrival       string
	ArrivalBucket int
}

type orgCapacity struct {
	org       int
	remaining int
}

// SourceGenerator streams deterministic records without retaining source rows.
type SourceGenerator struct {
	profile Profile
	asOf    time.Time
	index   int
	record  SourceRecord

	remaining [100][KindCount]int
	org       int
	kind      int

	extras         [100][]int
	homeAnchorNext [100]int
	extraNext      [100]int
	humanSeen      [100]int
	deploymentSeen [100]int
	clusterAnchors [100]int
	replaySeen     int
}

func NewSourceGenerator(profile Profile, asOf time.Time) *SourceGenerator {
	generator := &SourceGenerator{profile: profile, asOf: asOf.UTC()}
	generator.remaining = allocateOrganizationKinds(profile)
	for actor := 7490; actor < 9990; actor++ {
		home := HomeOrgForActor(actor)
		generator.extras[(home+1)%96] = append(generator.extras[(home+1)%96], actor)
		if actor >= 9490 {
			generator.extras[(home+2)%96] = append(generator.extras[(home+2)%96], actor)
		}
	}
	return generator
}

func allocateOrganizationKinds(profile Profile) (allocation [100][KindCount]int) {
	remaining := profile.OrgQuotas
	allocateExact := func(kind, org, count int) {
		allocation[org][kind] += count
		remaining[org] -= count
	}
	for org := 0; org < 20; org++ {
		allocateExact(KindApprovals, org, 5000/profile.Divisor)
	}
	for org := 50; org < 60; org++ {
		allocateExact(KindFleetRollouts, org, 10000/profile.Divisor)
	}
	allocateExact(KindDeployments, 96, profile.OrgQuotas[96])
	capacities := []orgCapacity{}
	for org := 50; org < 100; org++ {
		if org != 96 {
			capacities = append(capacities, orgCapacity{org: org, remaining: remaining[org]})
		}
	}
	deployment := proportional(capacities, profile.KindTotals[KindDeployments]-allocation[96][KindDeployments])
	for _, item := range deployment {
		allocateExact(KindDeployments, item.org, item.remaining)
	}
	for org := 0; org < 100; org++ {
		if remaining[org] < 0 || (org == 96 && remaining[org] != 0) {
			panic("deterministic scale allocation overflow")
		}
		allocateExact(KindGeneral, org, remaining[org])
	}
	for kind := 0; kind < KindCount; kind++ {
		total := 0
		for org := 0; org < 100; org++ {
			total += allocation[org][kind]
		}
		if total != profile.KindTotals[kind] {
			panic(fmt.Sprintf("deterministic scale kind %d total %d, want %d", kind, total, profile.KindTotals[kind]))
		}
	}
	return allocation
}

func proportional(capacities []orgCapacity, total int) []orgCapacity {
	result := append([]orgCapacity(nil), capacities...)
	limits := append([]orgCapacity(nil), capacities...)
	capacityTotal := 0
	for _, item := range result {
		capacityTotal += item.remaining
	}
	type remainder struct {
		index int
		value int64
	}
	remainders := []remainder{}
	allocated := 0
	for i := range result {
		numerator := int64(result[i].remaining) * int64(total)
		share := int(numerator / int64(capacityTotal))
		result[i].remaining = share
		allocated += share
		remainders = append(remainders, remainder{index: i, value: numerator % int64(capacityTotal)})
	}
	sort.Slice(remainders, func(i, j int) bool {
		if remainders[i].value == remainders[j].value {
			return remainders[i].index < remainders[j].index
		}
		return remainders[i].value > remainders[j].value
	})
	left := total - allocated
	for left > 0 {
		progress := false
		for _, item := range remainders {
			index := item.index
			if result[index].remaining < limits[index].remaining {
				result[index].remaining++
				left--
				progress = true
				if left == 0 {
					break
				}
			}
		}
		if !progress {
			panic("deterministic proportional allocation has insufficient capacity")
		}
	}
	return result
}

func (g *SourceGenerator) Next() bool {
	for g.org < 100 {
		for g.kind < KindCount && g.remaining[g.org][g.kind] == 0 {
			g.kind++
		}
		if g.kind == KindCount {
			g.org++
			g.kind = 0
			continue
		}
		category := g.index % 100
		record := SourceRecord{Index: g.index, Org: g.org, Kind: g.kind, Actor: -1, Cluster: -1, Arrival: "initial", ArrivalBucket: -1}
		switch {
		case category < 55:
			record.OccurredAt = g.asOf.Add(-time.Duration((g.index*37)%288+1)*5*time.Minute + time.Second)
		case category < 80:
			record.OccurredAt = g.asOf.Add(-24*time.Hour - time.Duration((g.index*31)%288+1)*5*time.Minute + time.Second)
		case category < 90:
			record.OccurredAt = g.asOf.Add(-time.Duration(2+g.index%5)*24*time.Hour - time.Duration(g.index%20)*time.Hour)
		case category < 95:
			record.OccurredAt = g.asOf.Add(-time.Duration(8+g.index%22)*24*time.Hour - time.Hour)
		case category < 98:
			record.Arrival = "late"
			if (g.index/100)%2 == 0 {
				record.OccurredAt = g.asOf.Add(-time.Duration(g.index%24+1) * 5 * time.Minute)
			} else {
				record.OccurredAt = g.asOf.Add(-24*time.Hour - time.Duration(g.index%24+1)*5*time.Minute)
			}
		default:
			record.Arrival = "arriving"
			record.ArrivalBucket = (g.index / 100) % 10
			record.OccurredAt = g.asOf.Add(time.Duration(record.ArrivalBucket)*5*time.Minute + time.Minute)
		}
		if g.kind == KindGeneral || g.kind == KindApprovals {
			base, capacity := homeActorRange(g.org)
			anchored := false
			if category < 55 && g.homeAnchorNext[g.org] < capacity {
				record.Actor = base + g.homeAnchorNext[g.org]
				g.homeAnchorNext[g.org]++
				anchored = true
			} else if category < 55 && g.extraNext[g.org] < len(g.extras[g.org]) {
				record.Actor = g.extras[g.org][g.extraNext[g.org]]
				g.extraNext[g.org]++
				anchored = true
			} else {
				record.Actor = base + g.humanSeen[g.org]%capacity
			}
			g.humanSeen[g.org]++
			if anchored {
				record.OccurredAt = g.asOf.Add(-30*time.Minute + time.Duration(g.index%60)*time.Second)
			}
		}
		if g.kind == KindDeployments {
			local := g.deploymentSeen[g.org] % 4
			record.Cluster = (g.org-50)*4 + local
			g.deploymentSeen[g.org]++
			if category >= 80 && category < 90 && g.replaySeen < outboxReplayTarget(g.profile) {
				record.OccurredAt = g.asOf.Add(-7*24*time.Hour + time.Duration(g.replaySeen)*time.Microsecond)
				g.replaySeen++
			}
			if category < 55 && g.clusterAnchors[g.org] < 4 {
				record.OccurredAt = g.asOf.Add(-20*time.Minute + time.Duration(g.index%60)*time.Second)
				g.clusterAnchors[g.org]++
			}
		}
		g.record = record
		g.remaining[g.org][g.kind]--
		g.index++
		return true
	}
	return false
}

func homeActorRange(org int) (base, capacity int) {
	switch {
	case org >= 0 && org < 6:
		return org * 105, 105
	case org >= 6 && org < 96:
		return 630 + (org-6)*104, 104
	case org == 97:
		return 9990, 1
	case org == 98:
		return 9991, 4
	case org == 99:
		return 9995, 5
	default:
		panic(fmt.Sprintf("organization %d has no human actor range", org))
	}
}

func (g *SourceGenerator) Record() SourceRecord { return g.record }

func outboxReplayTarget(profile Profile) int { return 20000 / profile.Divisor }

// OutboxReplayWindow is the dedicated one-second interval assigned to the
// exact replay population by SourceGenerator.
func OutboxReplayWindow(profile Profile, asOf time.Time) (time.Time, time.Time, int) {
	return asOf.Add(-7 * 24 * time.Hour), asOf.Add(-7*24*time.Hour + time.Second), outboxReplayTarget(profile)
}

func OutboxReplayCount(profile Profile, asOf time.Time) int {
	_, _, count := OutboxReplayWindow(profile, asOf)
	return count
}

// ManifestHash hashes only deterministic source shape fields.
func ManifestHash(profile Profile, asOf time.Time) (string, error) {
	hash := sha256.New()
	generator := NewSourceGenerator(profile, asOf)
	for generator.Next() {
		record := generator.Record()
		if _, err := fmt.Fprintf(hash, "%d\x00%d\x00%d\x00%d\x00%d\x00%d\x00%s\x00%d\n", record.Index, record.Org, record.Kind,
			record.Actor, record.Cluster, record.OccurredAt.UnixNano(), record.Arrival, record.ArrivalBucket); err != nil {
			return "", err
		}
	}
	return fmt.Sprintf("%x", hash.Sum(nil)), nil
}
