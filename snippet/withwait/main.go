// Same program with one line added at the end: a short sleep, which gives the
// workers a chance to run before main returns. HERE1 appears, which is the proof
// that the missing HERE1 in the original is a lifetime problem, not a logic bug.
package main

import (
	"fmt"
	"time"
)

func main() {
	cnp := make(chan func(), 10)
	for i := 0; i < 4; i++ {
		go func() {
			for f := range cnp {
				f()
			}
		}()
	}
	cnp <- func() {
		fmt.Println("HERE1")
	}
	fmt.Println("Hello")
	time.Sleep(50 * time.Millisecond)
}
