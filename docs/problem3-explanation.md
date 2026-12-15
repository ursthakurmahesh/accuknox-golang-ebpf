# Problem Statement 3: what the snippet does, and why HERE1 never prints

The code, as given:

```go
package main

import "fmt"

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
}
```

I ran it rather than reasoning about it in the abstract. `go run ./snippet/original`
prints exactly one line:

```
Hello
```

## 1. How the constructs work

- `make(chan func(), 10)` creates a **buffered channel of functions**. The channel
  is a queue of work; each element is a closure to be called later. The `10` is the
  buffer: the channel can hold ten values before a send has to wait for a receiver.
- `go func() { ... }()` starts a **goroutine** and runs the function literal in it.
  The trailing `()` is the call: without it the literal would be built and thrown
  away, and no goroutine would start.
- `for f := range cnp` **receives until the channel is closed**. Each worker sits
  here waiting for a job; when a value arrives it calls it, then loops back. A
  `range` over a channel ends only when the channel is closed, which this program
  never does, so the workers stay parked forever.
- `cnp <- func() { fmt.Println("HERE1") }` **sends a job**. The value is a closure
  that prints one line; the worker that receives it is the one that calls `f()`.

So the shape is a small **worker pool**: one producer (main), four consumers, one
shared buffered queue.

## 2. What this pattern is used for

- **Worker pools**: a fixed number of goroutines draining a queue, so concurrency
  is bounded instead of one goroutine per task.
- **Job queues and background pipelines**: HTTP handlers enqueue work, workers do
  it without the request waiting.
- **Rate and resource limiting**: N workers means at most N jobs run at once, which
  caps how many database connections or CPU-bound tasks are live.
- **Fan-out with graceful shutdown**: `close(ch)` after the producer finishes, then
  workers drain the queue and exit their `range` loops. This program is missing
  exactly that step.

## 3. Why the loop runs four times

Each iteration starts one more worker goroutine, so the pool has four consumers
and up to four jobs can run at the same time. The number is a concurrency setting,
nothing more: with one job in the queue, one worker takes it and the other three
stay blocked in `range`. It could be `for i := 0; i < runtime.NumCPU(); i++` or a
`-workers` flag with the same meaning. The loop variable `i` is not captured inside
the goroutine, so the classic "all goroutines see the last value of i" bug does not
apply here, though it would the moment the body used `i`.

## 4. Why `make(chan func(), 10)`

The capacity of 10 is what makes the send in main **non-blocking**. `main` drops the
job in the buffer and carries straight on to the next statement, whether or not a
worker has woken up yet. With an unbuffered channel (`make(chan func())`) the send
would not return until some receiver was ready to take the value, so main would have
to wait for a worker to be scheduled first. `snippet/nobuffer` shows that rendezvous:
the send and a receive have to meet.

Ten is arbitrary here, larger than the single job this program produces. In real use
the capacity is a small buffer that absorbs bursts so producers do not stall, kept
deliberately small so a stalled consumer shows up as back-pressure instead of
unbounded memory growth.

## 5. Why HERE1 is not printed

`main` returns almost immediately after the send. **When `main` returns, the program
exits**, and the runtime does not wait for other goroutines: they are killed wherever
they are. The job may be sitting in the channel buffer, or a worker may have just
received it, but there is no guarantee the worker reaches `f()` before the process
is gone. In practice the print never happens, and when it does appear it is timing
luck, not correctness.

The fix is to make main wait, or to synchronise on completion:

```go
var wg sync.WaitGroup
wg.Add(1)
cnp <- func() { defer wg.Done(); fmt.Println("HERE1") }
wg.Wait()
```

or, minimally, a short sleep, which is what `snippet/withwait` does to prove the
point:

```
$ go run ./snippet/withwait
Hello
HERE1
```

Same program, one extra line. HERE1 appears because main stayed alive long enough
for a worker to call the closure. That is the whole bug: the code has no
happens-before relationship between main returning and the job running, so the
program's exit races the work it just queued.

A second, quieter issue in the same code: the channel is never closed, so the four
workers never leave their `range` loops. In a long-lived program that is a
goroutine leak, four goroutines parked on a channel that will never receive again.
`close(cnp)` after the producer is done is the missing line.
