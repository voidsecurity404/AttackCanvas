package core

import (
	"fmt"
	"log"
	"runtime/debug"
)

// Recover contains a panic in a worker goroutine so one malformed or hostile
// response from a target can never crash the whole process. Defer it at the
// top of a goroutine body:
//
//	go func() {
//		defer wg.Done()
//		defer func() { <-sem }()
//		defer core.Recover(c)
//		// ...work that parses untrusted target data...
//	}()
//
// On a panic it recovers, logs the value with a stack trace, and lets the
// goroutine return normally so the rest of the scan keeps running. Pass the
// source's collector so the error surfaces in the scan UI; pass nil for
// plumbing goroutines that have no collector (it logs to the standard logger).
//
// The pipeline already recovers each source as a whole, but that recovery runs
// in the source's own goroutine and cannot catch a panic in a child worker
// goroutine it spawned — recover only works within the goroutine that panics.
// Every worker goroutine therefore needs its own deferred Recover.
func Recover(c *Collector) {
	if r := recover(); r != nil {
		msg := fmt.Sprintf("перехвачена паника в фоновой задаче: %v\n%s", r, debug.Stack())
		if c != nil {
			c.Log(LogError, msg)
			c.Flush()
		} else {
			log.Print(msg)
		}
	}
}
