// Package sshagent runs an ssh-agent held by the broker, usable by children
// that cannot read its keys: the broker keeps the key files under its own uid
// and passes only SSH_AUTH_SOCK to the child.
//
// ssh-agent's own socket cannot be handed over, whatever its mode: it calls
// getpeereid() and drops any peer that is neither root nor itself. So
// ssh-agent binds a private socket and the broker relays a second one to the
// executor's group. The relayed connection is the broker's own, so the relay
// makes the SO_PEERCRED check and forwards only the two requests the executor
// needs.
//
// Optional: with no [ssh] key no agent is started and nothing is injected.
package sshagent

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/andornaut/faramir/internal/config"
	"github.com/andornaut/faramir/internal/sockutil"
)

const (
	socketWait = 10 * time.Second
	// How many executor connections the proxy relays at once, each costing two
	// descriptors. It has to clear a real playbook's fork count, ansible-playbook
	// -f 100 authenticating to a hundred hosts at once, and bounds the broker's
	// descriptor table rather than fairness between commands.
	maxRelays = 256
	// How long the agent the proxy relays to may take over one request. It is
	// the broker's own ssh-agent signing with a key already loaded, so this bounds
	// a stuck agent rather than a slow one.
	upstreamTimeout = 30 * time.Second
	// ssh-agent's own limit on a single message.
	maxAgentMessage = 256 * 1024
	// The mode the proxy socket ends up with once its group is the executor's.
	// Not configurable: it is one half of a boundary whose other half is
	// exec_group, and widening it would admit accounts no group names.
	socketMode = 0o660
)

// firstRequestTimeout is how long a connection may sit before its first relayed
// request. Dropped once one arrives, an ssh session going hours between
// signatures, so there is no idle bound to be had here.
//
// A refused request does not drop it: that closes the cheapest way to sit on a
// relay slot and no more, a peer that sends a real REQUEST_IDENTITIES first
// reaching the same idle state. maxRelays is what bounds a peer determined to
// hold slots. A variable so a test need not wait it out.
var firstRequestTimeout = 30 * time.Second

// The two requests the executor may make: list the public halves, and sign.
const (
	agentRequestIdentities = 11
	agentSignRequest       = 13
)

// SSH_AGENT_FAILURE, framed.
var agentFailure = []byte{0, 0, 0, 1, 5}

type Agent struct {
	config config.SshConfig
	cmd    *exec.Cmd
	// exited is closed once cmd has been waited for.
	exited chan struct{}
	// socket is the executor's; private is ssh-agent's, reached only here.
	socket   string
	private  string
	listener net.Listener
	slots    chan struct{}
	closing  atomic.Bool

	// The live executor connections, so Stop can close them.
	mu    sync.Mutex
	conns map[net.Conn]struct{}
}

func New(cfg config.SshConfig) *Agent {
	return &Agent{
		config: cfg,
		slots:  make(chan struct{}, maxRelays),
		conns:  map[net.Conn]struct{}{},
	}
}

func (a *Agent) Enabled() bool { return a.config.Key != "" }

// Env is what to add to a child's environment. Empty unless the agent runs.
func (a *Agent) Env() map[string]string {
	if a.socket == "" {
		return map[string]string{}
	}
	return map[string]string{"SSH_AUTH_SOCK": a.socket}
}

// Start brings the agent up and loads the configured key. Failure is returned
// rather than logged, so the caller decides: the broker logs it and comes up,
// while `--check` and `doctor` fail on it. No key is not a failure: that is
// the host where SSH is arranged for the executor's uid some other way.
func (a *Agent) Start() error {
	if !a.Enabled() {
		return nil
	}
	a.closing.Store(false)
	path := a.config.AgentSocket
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return fmt.Errorf("cannot prepare %s: %w", path, err)
	}
	private := path + ".private"
	for _, stale := range []string{path, private} {
		if err := removeStale(stale); err != nil {
			return fmt.Errorf("cannot prepare %s: %w", stale, err)
		}
	}

	// -D keeps it a child of this process, so it dies with it rather than
	// lingering with the key loaded.
	cmd := exec.CommandContext(context.Background(), a.config.SshAgent, "-D", "-a", private)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = nil, nil, nil
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("cannot start %s: %w", a.config.SshAgent, err)
	}
	a.cmd = cmd
	// The one Wait, so both the startup poll and Stop can tell it has exited.
	exited := make(chan struct{})
	a.exited = exited
	go func() { _ = cmd.Wait(); close(exited) }()

	if !a.awaitSocket(private) {
		a.Stop()
		return fmt.Errorf("%s did not create %s", a.config.SshAgent, private)
	}
	a.private = private

	// Before the socket is bound, so there is no window in which a command reaches
	// an agent holding nothing.
	if err := a.add(a.config.Key, private); err != nil {
		a.Stop()
		return fmt.Errorf("[ssh] key %s: %w", a.config.Key, err)
	}

	listener, err := listen(path)
	if err != nil {
		a.Stop()
		return fmt.Errorf("cannot serve %s: %w", path, err)
	}
	a.listener = listener
	a.grantExecutorAccess(path)
	a.socket = path
	// private by value: Stop clears the field, and a connection accepted then
	// would read it mid-write.
	go a.serve(listener, private)

	log.Printf("ssh-agent on %s holding %s", path, a.config.Key)
	return nil
}

func removeStale(path string) error {
	if _, err := os.Lstat(path); err != nil {
		// Nothing at the path is nothing to remove.
		return nil //nolint:nilerr // an absent socket is the wanted state
	}
	return os.Remove(path)
}

// listen binds the proxy socket 0600, which grantExecutorAccess widens. Umask
// rather than a later chmod: the mode is checked only at connect time, so a
// connection accepted in between would keep working.
func listen(path string) (net.Listener, error) {
	previous := syscall.Umask(0o177)
	defer syscall.Umask(previous)
	return (&net.ListenConfig{}).Listen(context.Background(), "unix", path)
}

func (a *Agent) serve(listener net.Listener, private string) {
	delay := time.Duration(0)
	for {
		conn, err := listener.Accept()
		if err != nil {
			if a.closing.Load() {
				return
			}
			// Returning would leave a live socket accepting nothing, so a command's
			// connect would sit in the backlog until its own timeout.
			next, retry := sockutil.RetryAccept(err, delay)
			if !retry {
				log.Printf("ssh-agent proxy stopped accepting: %v", err)
				return
			}
			delay = next
			log.Printf("ssh-agent proxy could not accept (%v); retrying in %v", err, delay)
			time.Sleep(delay)
			continue
		}
		delay = 0
		select {
		case a.slots <- struct{}{}:
			go func() {
				defer func() { <-a.slots }()
				a.relay(conn, private)
			}()
		default:
			// Refusing beats queueing: an immediate authentication failure the command
			// can report.
			log.Printf("ssh-agent proxy at %d connections; refusing another", maxRelays)
			_ = conn.Close()
		}
	}
}

// relay carries one executor connection to ssh-agent and back, one exchange at
// a time. Not a blind byte pipe: the agent protocol has no read-only mode, so
// a connection that can sign can also send REMOVE_ALL_IDENTITIES; only listing
// and signing are forwarded. Serialised because refusing a request means
// writing to the client, which a concurrent copy would interleave with.
func (a *Agent) relay(client net.Conn, private string) {
	defer func() { _ = client.Close() }()
	if !a.permitted(client) {
		return
	}
	upstream, err := (&net.Dialer{}).DialContext(context.Background(), "unix", private)
	if err != nil {
		log.Printf("ssh-agent proxy cannot reach %s: %v", private, err)
		return
	}
	defer func() { _ = upstream.Close() }()
	// Stop closes what it finds here; otherwise an idle connection outlives the
	// agent it relays to.
	a.track(client)
	defer a.untrack(client)

	deadline := time.Now().Add(firstRequestTimeout)
	for {
		// Only the first request is on the clock: an ssh session may go hours
		// between signatures.
		_ = client.SetReadDeadline(deadline)
		request, err := readMessage(client)
		if err != nil {
			return
		}

		if kind := request[4]; kind != agentRequestIdentities && kind != agentSignRequest {
			log.Printf("ssh-agent proxy: refused request type %d: only list and sign are allowed", kind)
			// The protocol's own refusal rather than a dropped connection: ssh sends
			// session-bind@openssh.com under agent forwarding, and a client that sees
			// one request fail carries on.
			if _, err := client.Write(agentFailure); err != nil {
				return
			}
			continue
		}
		// Only a request the proxy will actually relay stops the clock.
		deadline = time.Time{}

		_ = upstream.SetDeadline(time.Now().Add(upstreamTimeout))
		if _, err := upstream.Write(request); err != nil {
			return
		}
		response, err := readMessage(upstream)
		if err != nil {
			return
		}
		_ = upstream.SetDeadline(time.Time{})
		if _, err := client.Write(response); err != nil {
			return
		}
	}
}

// readMessage reads one length-prefixed agent message, header included.
func readMessage(conn net.Conn) ([]byte, error) {
	var header [4]byte
	if _, err := io.ReadFull(conn, header[:]); err != nil {
		return nil, err
	}
	length := binary.BigEndian.Uint32(header[:])
	// Neither is a message the other end could have meant.
	if length == 0 || length > maxAgentMessage {
		return nil, fmt.Errorf("agent message of %d bytes", length)
	}
	message := make([]byte, 4+int(length))
	copy(message, header[:])
	if _, err := io.ReadFull(conn, message[4:]); err != nil {
		return nil, err
	}
	return message, nil
}

func (a *Agent) track(client net.Conn) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.conns[client] = struct{}{}
}

func (a *Agent) untrack(client net.Conn) {
	a.mu.Lock()
	defer a.mu.Unlock()
	delete(a.conns, client)
}

// closeRelays drops every live executor connection, outside the lock: each
// relay takes it on the way out.
func (a *Agent) closeRelays() {
	a.mu.Lock()
	live := make([]net.Conn, 0, len(a.conns))
	for conn := range a.conns {
		live = append(live, conn)
	}
	clear(a.conns)
	a.mu.Unlock()
	for _, conn := range live {
		_ = conn.Close()
	}
}

// permitted is the SO_PEERCRED check every other faramir socket makes. The
// relayed connection is the broker's own, so ssh-agent's getpeereid() passes
// whoever reaches this socket, leaving socketMode and the socket's group as the
// only other boundary.
func (a *Agent) permitted(client net.Conn) bool {
	peer, err := sockutil.PeerCred(client)
	if err != nil {
		log.Printf("ssh-agent proxy: SO_PEERCRED unavailable: %v", err)
		return false
	}
	return sockutil.Allowed(peer, "", a.config.ExecGroup)
}

func (a *Agent) awaitSocket(path string) bool {
	deadline := time.Now().Add(socketWait)
	for time.Now().Before(deadline) {
		if _, err := os.Stat(path); err == nil {
			return true
		}
		select {
		case <-a.exited:
			return false
		case <-time.After(50 * time.Millisecond):
		}
	}
	return false
}

// grantExecutorAccess lets the executor's uid connect, and nothing else. The
// chown needs the broker in the target group, which the unit arranges with
// SupplementaryGroups=.
func (a *Agent) grantExecutorAccess(path string) {
	group := a.config.ExecGroup
	if group == "" {
		return
	}
	g, err := user.LookupGroup(group)
	if err != nil {
		log.Printf("group %s does not exist, so the executor cannot use the agent", group)
		return
	}
	gid, err := strconv.Atoi(g.Gid)
	if err != nil {
		return
	}
	if err := os.Chown(path, -1, gid); err != nil {
		log.Printf("cannot hand %s to group %s: %v\n  add the broker to group %s", path, group, err, group)
		return
	}
	if err := os.Chmod(path, socketMode); err != nil { //nolint:gosec // G302: a socket its group must connect to
		log.Printf("cannot set mode on %s: %v", path, err)
	}
}

// add loads key into the agent at socketPath. The error is what ssh-add said,
// its last line, or the exit status where it said nothing.
func (a *Agent) add(key, socketPath string) error {
	cmd := exec.CommandContext(context.Background(), a.config.SshAdd, key)
	cmd.Env = []string{
		"SSH_AUTH_SOCK=" + socketPath,
		"PATH=/usr/local/bin:/usr/bin:/bin",
		"HOME=" + envOr("HOME", "/tmp"),
		// A passphrase-protected key fails rather than blocking startup.
		"SSH_ASKPASS_REQUIRE=never",
		"DISPLAY=",
	}
	out, err := cmd.CombinedOutput()
	if err == nil {
		return nil
	}
	if said := lastLine(string(out)); said != "" {
		return fmt.Errorf("ssh-add: %s", said)
	}
	return fmt.Errorf("ssh-add: %w", err)
}

func (a *Agent) Stop() {
	a.closing.Store(true)
	if a.listener != nil {
		// Closing unlinks the socket.
		_ = a.listener.Close()
		a.listener = nil
	}
	// An established connection outlives the socket, so close those too.
	a.closeRelays()
	if a.cmd != nil && a.cmd.Process != nil {
		_ = a.cmd.Process.Signal(os.Interrupt)
		select {
		case <-a.exited:
		case <-time.After(5 * time.Second):
			_ = a.cmd.Process.Kill()
		}
	}
	a.cmd = nil
	for _, path := range []string{a.socket, a.private} {
		if path != "" {
			_ = os.Remove(path)
		}
	}
	a.socket = ""
	a.private = ""
}

func envOr(name, fallback string) string {
	if v := os.Getenv(name); v != "" {
		return v
	}
	return fallback
}

// lastLine is where ssh-add puts its reason.
func lastLine(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.LastIndexByte(s, '\n'); i >= 0 {
		return s[i+1:]
	}
	return s
}
