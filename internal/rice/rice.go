// Package rice owns versioned RICE proposal records and immutable Reach history.
package rice

import (
	"fmt"
	"math"
)

func ValidateScores(impact float64, confidence int, effort float64) error {
	switch impact {
	case 0.25, 0.5, 1, 2, 3:
	default:
		return fmt.Errorf("rice: impact must be one of 0.25, 0.5, 1, 2, 3")
	}
	if confidence < 0 || confidence > 100 {
		return fmt.Errorf("rice: confidence must be between 0 and 100")
	}
	if math.IsNaN(effort) || math.IsInf(effort, 0) || effort < 0.01 || effort > 1000 {
		return fmt.Errorf("rice: effort must be between 0.01 and 1000 person-months")
	}
	if math.Abs(effort*100-math.Round(effort*100)) > 1e-8 {
		return fmt.Errorf("rice: effort must use at most two decimal places")
	}
	return nil
}

func CalculateScore(reach int64, impact float64, confidence int, effort float64) float64 {
	if reach < 0 {
		return 0
	}
	raw := float64(reach) * impact * (float64(confidence) / 100) / effort
	return math.Floor(raw*1_000_000+0.5) / 1_000_000
}
