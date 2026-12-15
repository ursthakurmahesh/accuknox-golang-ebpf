// What the buffer is for. With an unbuffered channel the send blocks until a
// worker is ready to receive; with capacity 10 it never does. This variant prints
// the order of events with an unbuffered channel, where the send and a receive
// have to meet.
package main

import (
	"fmt"
	"time"
)

func main() {
	jobs := make(chan func()) // unbuffered
	go func() {
		for f := range jobs {
			fmt.Println("worker received a job")
			f()
		}
	}()

	fmt.Println("about to send")
	jobs <- func() { fmt.Println("HERE1") }
	fmt.Println("send returned")
	time.Sleep(50 * time.Millisecond)
}
