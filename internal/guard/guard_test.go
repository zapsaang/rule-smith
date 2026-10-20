package guard

import (
	"errors"
	"testing"
)

func TestVolumeGuard(t *testing.T) {
	t.Run("TestShrinkSkip", func(t *testing.T) {
		oldSize := 10000
		newSize := 500 // 500 < 10000 * 0.1 (1000)

		err := CheckVolume(oldSize, newSize, false)
		if !errors.Is(err, ErrRejectedShrink) {
			t.Errorf("expected ErrRejectedShrink, got %v", err)
		}
	})

	t.Run("TestSmallSourceFloor", func(t *testing.T) {
		oldSize := 3000 // < 4096 floor
		newSize := 100  // Even though < 10%, oldSize < 4096 so it is accepted

		err := CheckVolume(oldSize, newSize, false)
		if err != nil {
			t.Errorf("expected nil error for small source below floor, got %v", err)
		}
	})

	t.Run("TestFirstRunAccept", func(t *testing.T) {
		oldSize := 0
		newSize := 5000

		err := CheckVolume(oldSize, newSize, false)
		if err != nil {
			t.Errorf("expected nil error on first run (no baseline), got %v", err)
		}
	})

	t.Run("TestNormalChange", func(t *testing.T) {
		oldSize := 10000
		newSize := 9500

		err := CheckVolume(oldSize, newSize, false)
		if err != nil {
			t.Errorf("expected nil error for normal change, got %v", err)
		}
	})

	t.Run("TestForce", func(t *testing.T) {
		oldSize := 10000
		newSize := 500 // would normally be rejected

		err := CheckVolume(oldSize, newSize, true) // force = true
		if err != nil {
			t.Errorf("expected nil error when force=true, got %v", err)
		}
	})
}
