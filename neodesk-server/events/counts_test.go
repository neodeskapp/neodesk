package events

import "testing"

// The bus counts what it publishes and what a slow subscriber misses.
func TestBusCountsPublishedAndDropped(t *testing.T) {
	bus := NewBus()
	sub := bus.Subscribe("")
	defer bus.Unsubscribe(sub)
	n := cap(sub.Ch) + 3
	for range n {
		bus.Publish(Event{Type: EventPeerOnline})
	}
	if got := bus.Published(); got != int64(n) {
		t.Errorf("Published = %d, want %d", got, n)
	}
	if got := bus.DroppedSlow(); got != 3 {
		t.Errorf("DroppedSlow = %d, want 3", got)
	}
	if got := bus.DroppedCluster(); got != 0 {
		t.Errorf("DroppedCluster = %d, want 0", got)
	}
}
