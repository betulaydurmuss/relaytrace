package demo

import (
	"bytes"
	"testing"
)

func TestSameEveryTime(t *testing.T) {
	a, b := Items(), Items()
	if len(a) != len(b) || len(a) < 150 {
		t.Fatal(len(a), len(b))
	}
	for i := range a {
		if !bytes.Equal(a[i].Data, b[i].Data) || i > 0 && a[i].At.Before(a[i-1].At) {
			t.Fatalf("message %d", i)
		}
	}
}
