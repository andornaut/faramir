package broker

import (
	"encoding/json"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/andornaut/faramir/internal/execclient"
	"github.com/andornaut/faramir/internal/redact"
	"github.com/andornaut/faramir/internal/sockutil"
	"github.com/andornaut/faramir/internal/version"
)

// Serve waits on every connection goroutine before it returns, and a stream
// idling between chunks sits in a read [command] max_timeout_sec away. Nothing
// else ends that wait, so a stop took as long as the slowest peer: systemd gives
// TimeoutStopSec and then kills the broker instead of it exiting.
func TestClosingDoesNotWaitOutAStreamIdlingBetweenChunks(t *testing.T) {
	s := newServer(t, map[string]string{"db/password": "hunter2-correct-horse"})
	if _, err := s.Listen(); err != nil {
		t.Fatal(err)
	}
	served := make(chan struct{})
	go func() { defer close(served); _ = s.Serve() }()
	t.Cleanup(func() { _ = s.Close() })

	conn, err := (&net.Dialer{}).DialContext(t.Context(), "unix", s.Config.Server.SocketPath)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	lines := sockutil.NewLineReader(conn, 1<<20)

	// One chunk saying another follows, and then nothing: the broker is now
	// parked in a read for as long as a brokered command may take.
	if err := sockutil.Send(conn, map[string]any{
		"op": "redact", "text": "x", "more": true,
		"version": version.Version}); err != nil {
		t.Fatal(err)
	}
	if _, err := lines.Next(); err != nil {
		t.Fatalf("the first chunk was not answered: %v", err)
	}

	start := time.Now()
	_ = s.Close()
	select {
	case <-served:
		if waited := time.Since(start); waited > 5*time.Second {
			t.Errorf("Serve took %v to return", waited)
		}
	case <-time.After(15 * time.Second):
		t.Fatalf("Serve did not return within 15s of Close, with [command] "+
			"max_timeout_sec at %ds: an idle stream is holding shutdown, which "+
			"systemd ends by killing the broker", s.Config.Command.MaxTimeoutSec)
	}
}

// The same for a connection that has sent nothing at all, where what ends the
// read is peerWait rather than the inter-chunk deadline.
func TestClosingDoesNotWaitOutASilentPeer(t *testing.T) {
	s := newServer(t, map[string]string{"db/password": "hunter2-correct-horse"})
	if _, err := s.Listen(); err != nil {
		t.Fatal(err)
	}
	served := make(chan struct{})
	go func() { defer close(served); _ = s.Serve() }()
	t.Cleanup(func() { _ = s.Close() })

	conn, err := (&net.Dialer{}).DialContext(t.Context(), "unix", s.Config.Server.SocketPath)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	// Give the broker a moment to be in its read before Close.
	time.Sleep(50 * time.Millisecond)

	_ = s.Close()
	select {
	case <-served:
	case <-time.After(15 * time.Second):
		t.Fatal("Serve did not return within 15s of Close for a peer that said nothing")
	}
}

// A connection accepted as Close ran is dropped rather than served: nothing is
// going to interrupt a goroutine that started after the sweep.
func TestAConnectionArrivingDuringCloseIsNotServed(t *testing.T) {
	s := newServer(t, map[string]string{"db/password": "hunter2-correct-horse"})
	left, right := net.Pipe()
	defer func() { _ = left.Close(); _ = right.Close() }()

	if !s.track(left) {
		t.Fatal("a connection was refused before Close")
	}
	s.untrack(left)
	_ = s.Close()
	if s.track(right) {
		t.Error("a connection was accepted for serving after Close, so nothing " +
			"would unblock it")
	}
}

// A chunk the broker refuses ends the connection. Continuing would hold a
// goroutine on the long inter-chunk deadline for a stream that has already been
// told it is not going to be redacted.
func TestARefusedChunkEndsTheConnection(t *testing.T) {
	// A managed file that was found and did not load: the broker knows values
	// are missing and cannot say which, so it refuses.
	s := newUnreadableServer(t)
	dial := serving(t, s)
	conn, lines := dial()

	if err := sockutil.Send(conn, map[string]any{
		"op": "redact", "text": "x", "more": true,
		"version": version.Version}); err != nil {
		t.Fatal(err)
	}
	line, err := lines.Next()
	if err != nil {
		t.Fatal(err)
	}
	if line == nil {
		t.Fatal("the refused chunk was not answered at all")
	}

	// Bounded, or a connection left open would park this read on the broker's
	// inter-chunk deadline instead of failing the test.
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	next, err := lines.Next()
	if err != nil {
		t.Fatalf("the connection was still open after a refusal: %v", err)
	}
	if next != nil {
		t.Errorf("a second response arrived: %s", next)
	}
}

// runThroughClose starts a run, closes the broker while it is in flight and
// then lets it finish with this output. It returns the caller's connection and
// a channel closed when Serve returns.
func runThroughClose(t *testing.T, output string) (net.Conn, <-chan struct{}) {
	t.Helper()
	s := newServer(t, map[string]string{"a/b": goodValue})
	started, release := make(chan struct{}), make(chan struct{})
	s.exec = func(_ *redact.Redactor, sink func(string), _ execclient.Request) (*execclient.Result, error) {
		close(started)
		<-release
		sink(output)
		return &execclient.Result{ExitCode: 7, Output: output}, nil
	}
	if _, err := s.Listen(); err != nil {
		t.Fatal(err)
	}
	served := make(chan struct{})
	go func() { defer close(served); _ = s.Serve() }()
	t.Cleanup(func() { _ = s.Close() })

	conn, err := (&net.Dialer{}).DialContext(t.Context(), "unix", s.Config.Server.SocketPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	if err := sockutil.Send(conn, map[string]any{
		"version": version.Version, "op": "run",
		"cmd": []string{"true"}, "cwd": t.TempDir(),
	}); err != nil {
		t.Fatal(err)
	}
	select {
	case <-started:
	case <-time.After(15 * time.Second):
		t.Fatal("the run never started")
	}
	_ = s.Close()
	close(release)
	return conn, served
}

// Shutdown waits for a command that is running, so its caller is still owed
// the answer: without it a command that ran reads as a broker that went away,
// and gets run again.
func TestARunThatOutlivesCloseStillAnswersItsCaller(t *testing.T) {
	conn, served := runThroughClose(t, "done")
	_ = conn.SetReadDeadline(time.Now().Add(15 * time.Second))
	line, err := sockutil.NewLineReader(conn, 1<<20).Next()
	if err != nil || len(line) == 0 {
		t.Fatalf("no reply to a run that finished after Close: %q, %v", line, err)
	}
	var response struct {
		ExitCode *int   `json:"exit_code"`
		Output   string `json:"output"`
	}
	if err := json.Unmarshal(line, &response); err != nil {
		t.Fatalf("reply %q: %v", line, err)
	}
	if response.ExitCode == nil || *response.ExitCode != 7 || response.Output != "done" {
		t.Errorf("reply = %s, want exit 7 and the output", line)
	}
	select {
	case <-served:
	case <-time.After(15 * time.Second):
		t.Fatal("Serve did not return after the reply")
	}
}

// And a caller that does not read that answer holds the stop for no longer
// than closingReplyWait, which is what keeps it under TimeoutStopSec.
func TestAReplyOwedAfterCloseDoesNotHoldShutdown(t *testing.T) {
	original := closingReplyWait
	closingReplyWait = 200 * time.Millisecond
	t.Cleanup(func() { closingReplyWait = original })

	// Larger than a socket buffer, so the write blocks on a peer not reading.
	_, served := runThroughClose(t, strings.Repeat("x", 8<<20))
	select {
	case <-served:
	case <-time.After(10 * time.Second):
		t.Fatal("Serve did not return: a peer that never reads its reply is " +
			"holding shutdown past closingReplyWait")
	}
}
