package adoption

import (
	"testing"
	"time"
)

func TestWindowsAndSmallCohorts(t *testing.T) {
	asOf := time.Date(2026, time.January, 15, 12, 5, 0, 0, time.UTC)
	for window, want := range map[Window]time.Duration{Window24h: 24 * time.Hour, Window7d: 7 * 24 * time.Hour, Window30d: 30 * 24 * time.Hour} {
		start, end, err := WindowBounds(asOf, window)
		if err != nil {
			t.Fatalf("WindowBounds(%s): %v", window, err)
		}
		if !end.Equal(asOf) || !start.Equal(asOf.Add(-want)) {
			t.Errorf("WindowBounds(%s) = %s, %s; want %s, %s", window, start, end, asOf.Add(-want), asOf)
		}
	}
	if _, _, err := WindowBounds(asOf.Add(time.Second), Window24h); err == nil {
		t.Error("non-five-minute asOf was accepted")
	}
	if got := BucketStart(asOf.Add(4*time.Minute + 59*time.Second)); !got.Equal(asOf) {
		t.Errorf("BucketStart = %s, want %s", got, asOf)
	}
	for count, want := range map[int64]bool{0: false, 1: true, 4: true, 5: false, 100: false} {
		if got := IsSmallCohort(count); got != want {
			t.Errorf("IsSmallCohort(%d) = %t, want %t", count, got, want)
		}
	}
}

func TestRateTrendUsesPercentagePointsAndRelativeChange(t *testing.T) {
	previous := 0.25
	trend := CompareRateTrend(0.5, &previous)
	if trend.Status != "ok" || trend.AbsoluteChangePercentagePoints == nil || *trend.AbsoluteChangePercentagePoints != 25 ||
		trend.PercentChange == nil || *trend.PercentChange != 100 {
		t.Fatalf("rate trend = %+v, want +25 percentage points and +100%%", trend)
	}
	zero := 0.0
	trend = CompareRateTrend(0.5, &zero)
	if trend.PercentChange != nil || trend.Reason != "zero_baseline" || trend.AbsoluteChangePercentagePoints == nil || *trend.AbsoluteChangePercentagePoints != 50 {
		t.Fatalf("zero-baseline rate trend = %+v", trend)
	}
}

func TestCountTrend(t *testing.T) {
	previous := int64(4)
	trend := CompareCountTrend(6, &previous)
	if trend.Status != "ok" || trend.PreviousValue == nil || *trend.PreviousValue != 4 || trend.AbsoluteChange == nil || *trend.AbsoluteChange != 2 || trend.PercentChange == nil || *trend.PercentChange != 50 {
		t.Fatalf("trend = %+v, want previous=4 absolute=2 percent=50", trend)
	}
	zero := int64(0)
	trend = CompareCountTrend(0, &zero)
	if trend.Status != "ok" || trend.AbsoluteChange == nil || *trend.AbsoluteChange != 0 || trend.PercentChange != nil || trend.Reason != "zero_baseline" {
		t.Fatalf("zero-baseline trend = %+v", trend)
	}
	trend = CompareCountTrend(6, nil)
	if trend.Status != "unknown" || trend.Reason != "insufficient_history" || trend.PreviousValue != nil {
		t.Fatalf("missing-history trend = %+v", trend)
	}
}
