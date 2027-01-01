// Package rice owns versioned RICE proposal records and immutable Reach history.
package rice

import (
	"fmt"
	"math"
	"math/big"
	"strconv"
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
	if reach < 0 || effort <= 0 {
		return 0
	}
	// Parse the user-facing decimal forms rather than their binary float bits.
	// This preserves exact decimal half-up boundaries such as 0.0015625.
	decimalRat := func(value float64) *big.Rat {
		rat, ok := new(big.Rat).SetString(strconv.FormatFloat(value, 'f', -1, 64))
		if !ok {
			return new(big.Rat)
		}
		return rat
	}
	score := new(big.Rat).SetInt64(reach)
	score.Mul(score, decimalRat(impact))
	score.Mul(score, new(big.Rat).SetInt64(int64(confidence)))
	denominator := new(big.Rat).Mul(decimalRat(effort), big.NewRat(100, 1))
	score.Quo(score, denominator)

	scaled := new(big.Rat).Mul(score, big.NewRat(1_000_000, 1))
	quotient, remainder := new(big.Int), new(big.Int)
	quotient.QuoRem(scaled.Num(), scaled.Denom(), remainder)
	if new(big.Int).Lsh(remainder, 1).Cmp(scaled.Denom()) >= 0 {
		quotient.Add(quotient, big.NewInt(1))
	}
	rounded, _ := new(big.Rat).SetFrac(quotient, big.NewInt(1_000_000)).Float64()
	return rounded
}
