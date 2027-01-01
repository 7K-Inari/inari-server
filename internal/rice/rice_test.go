package rice

import "testing"

func TestScoreValidationAndRounding(t *testing.T) {
	if got := CalculateScore(100, 2, 80, 4); got != 40 {
		t.Errorf("CalculateScore(100,2,80,4) = %f, want 40.000000", got)
	}
	if got := CalculateScore(1, 1, 1, 3); got != 0.003333 {
		t.Errorf("rounded score = %f, want 0.003333", got)
	}
	if got := CalculateScore(1, 0.25, 1, 1.6); got != 0.001563 {
		t.Errorf("exact half-up score = %f, want 0.001563", got)
	}
	for _, test := range []struct {
		impact     float64
		confidence int
		effort     float64
		valid      bool
	}{
		{0.25, 0, 0.01, true}, {0.5, 50, 1, true}, {1, 100, 1000, true}, {2, 80, 4, true}, {3, 90, 0.25, true},
		{0.75, 50, 1, false}, {2, -1, 1, false}, {2, 101, 1, false}, {2, 50, 0, false}, {2, 50, 0.011, false}, {2, 50, 1000.01, false},
	} {
		err := ValidateScores(test.impact, test.confidence, test.effort)
		if (err == nil) != test.valid {
			t.Errorf("ValidateScores(%v,%d,%v) err=%v, valid=%t", test.impact, test.confidence, test.effort, err, test.valid)
		}
	}
}
