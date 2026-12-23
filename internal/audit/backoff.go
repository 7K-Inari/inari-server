package audit

import "time"

func workerBackoff(attempt int) time.Duration {
	if attempt <= 1 {
		return time.Second
	}
	switch attempt {
	case 2:
		return 2 * time.Second
	case 3:
		return 5 * time.Second
	case 4:
		return 10 * time.Second
	default:
		return 30 * time.Second
	}
}

func jitterBackoff(attempt int, source func() float64) time.Duration {
	return applyWorkerJitter(workerBackoff(attempt), source)
}

func (w *Worker) retryDelay(attempt int) time.Duration {
	delay := workerBackoff(attempt)
	if delay < w.retryMin {
		delay = w.retryMin
	}
	if delay > w.retryMax {
		delay = w.retryMax
	}
	return applyWorkerJitter(delay, w.jitter)
}

func applyWorkerJitter(delay time.Duration, source func() float64) time.Duration {
	fraction := source()
	if fraction < 0 {
		fraction = 0
	}
	if fraction > 1 {
		fraction = 1
	}
	return time.Duration(fraction * float64(delay))
}
