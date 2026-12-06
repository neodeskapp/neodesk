//go:build race

package encode

// raceOn: the race detector makes the junk tests ten times slower and
// finds nothing in them, they run on one goroutine; they run fewer
// events then.
const raceOn = true
