package guard

import (
	"errors"
	"fmt"
)

const (
	// ShrinkRatio defines the threshold below which a newly fetched body is considered abnormally shrunken (10%).
	ShrinkRatio = 0.1

	// SmallSourceFloor defines the minimum size (4096 bytes) for a source baseline to activate volume guardrails.
	// Lists smaller than 4096 bytes can legitimately fluctuate by more than 90% without being malicious or broken.
	SmallSourceFloor = 4096
)

var (
	ErrRejectedShrink = errors.New("rejected-shrink")
)

// CheckVolume verifies that the new content size has not shrunk abnormally compared to the baseline.
// When force is true, volume guardrail is bypassed.
func CheckVolume(oldBytes, newBytes int, force bool) error {
	if force {
		return nil
	}
	if oldBytes < SmallSourceFloor {
		return nil
	}
	if float64(newBytes) < float64(oldBytes)*ShrinkRatio {
		return fmt.Errorf("%w: new size %d is less than 10%% of old size %d", ErrRejectedShrink, newBytes, oldBytes)
	}
	return nil
}
