package main

import "testing"

func TestGetenvUint8(t *testing.T) {
	for in, want := range map[string]uint8{
		"": 2, "0": 0, "7": 7, "255": 255, "256": 2, "-1": 2, "x": 2,
	} {
		t.Setenv("SCADA_TEST_UNIT", in)
		if got := getenvUint8("SCADA_TEST_UNIT", 2); got != want {
			t.Errorf("%q: got %d, want %d", in, got, want)
		}
	}
}
