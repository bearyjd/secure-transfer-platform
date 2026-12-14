package mtls

import (
	"context"
	"crypto/tls"
	"net"
	"sync"
	"time"
)

// gate is the listener a Server hands to net/http. It takes a connection from
// the listener beneath it only when fewer than limit handshakes are running,
// finishes that connection's TLS handshake itself, under a deadline of its own,
// and hands on only connections whose handshake succeeded. A connection that
// has not authenticated therefore costs a bounded number of sockets and
// goroutines, for a bounded time, and does not rely on what net/http happens to
// do with a connection's first bytes. While all places are taken, connections
// wait in the operating system's queue, where its own limits apply.
//
// The handshake includes the checks of the server's configuration, among them
// that the client's certificate is one of its role certificates. A connection
// that fails them is closed here, and net/http never sees it.
type gate struct {
	inner   net.Listener
	config  *tls.Config
	timeout time.Duration

	ctx     context.Context
	cancel  context.CancelFunc
	slots   chan struct{}
	results chan accepted
	workers sync.WaitGroup

	closing  sync.Once
	closeErr error // what closing the listener beneath returned

	mu      sync.Mutex
	pending map[net.Conn]struct{} // connections whose handshake is not done
}

// accepted is what Accept returns.
type accepted struct {
	conn net.Conn
	err  error
}

// newGate starts taking connections from inner. limit and timeout are positive.
func newGate(inner net.Listener, config *tls.Config, limit int, timeout time.Duration) *gate {
	ctx, cancel := context.WithCancel(context.Background())
	g := &gate{
		inner: inner, config: config, timeout: timeout,
		ctx: ctx, cancel: cancel,
		slots:   make(chan struct{}, limit),
		results: make(chan accepted),
		pending: make(map[net.Conn]struct{}),
	}
	g.workers.Add(1)
	go g.accept()
	return g
}

// accept takes connections from the listener beneath, one place for each.
func (g *gate) accept() {
	defer g.workers.Done()
	for {
		select {
		case g.slots <- struct{}{}:
		case <-g.ctx.Done():
			return
		}
		conn, err := g.inner.Accept()
		if err != nil {
			<-g.slots
			// As it is: net/http looks at its type, and waits and asks again
			// if it is temporary.
			select {
			case g.results <- accepted{err: err}:
				continue
			case <-g.ctx.Done():
				return
			}
		}
		if !g.track(conn) {
			_ = conn.Close()
			<-g.slots
			return
		}
		g.workers.Add(1)
		go g.handshake(conn)
	}
}

// handshake finishes the handshake of conn, and hands it on if it succeeds.
func (g *gate) handshake(conn net.Conn) {
	defer g.workers.Done()
	defer func() { <-g.slots }()

	ctx, cancel := context.WithTimeout(g.ctx, g.timeout)
	defer cancel()
	deadline, _ := ctx.Deadline()
	secured := tls.Server(recordConn{conn}, g.config)
	// The deadline is on the connection itself, so that a peer that sends
	// nothing, or a part of a record, is let go when it falls, and the context
	// lets Close end the handshake early.
	if err := conn.SetDeadline(deadline); err != nil {
		g.drop(conn)
		return
	}
	if err := secured.HandshakeContext(ctx); err != nil {
		g.drop(conn)
		return
	}
	// From here net/http sets the deadlines of the requests.
	if err := conn.SetDeadline(time.Time{}); err != nil {
		g.drop(conn)
		return
	}
	g.mu.Lock()
	delete(g.pending, conn)
	g.mu.Unlock()
	select {
	case g.results <- accepted{conn: secured}:
	case <-g.ctx.Done():
		_ = secured.Close()
	}
}

func (g *gate) track(conn net.Conn) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.ctx.Err() != nil {
		return false
	}
	g.pending[conn] = struct{}{}
	return true
}

// drop closes a connection that did not authenticate.
func (g *gate) drop(conn net.Conn) {
	g.mu.Lock()
	delete(g.pending, conn)
	g.mu.Unlock()
	_ = conn.Close()
}

func (g *gate) Accept() (net.Conn, error) {
	select {
	case r := <-g.results:
		return r.conn, r.err
	case <-g.ctx.Done():
		return nil, net.ErrClosed
	}
}

// Close closes the listener beneath and every connection that has not finished
// its handshake, and returns when the goroutines it started are done. Every call
// returns the listener's failure, whichever call closed it: net/http may close
// the gate first, and drops what that call returns.
func (g *gate) Close() error {
	g.closing.Do(func() {
		g.cancel()
		g.closeErr = g.inner.Close()
		g.mu.Lock()
		for conn := range g.pending {
			_ = conn.Close()
		}
		g.mu.Unlock()
		g.workers.Wait()
	})
	return g.closeErr
}

func (g *gate) Addr() net.Addr { return g.inner.Addr() }
