package yamux

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/ioutil"
	"log"
	"math"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Session is used to wrap a reliable ordered connection and to
// multiplex it into multiple streams.
type Session struct {
	// remoteGoAway indicates the remote side does
	// not want futher connections. Must be first for alignment.
	remoteGoAway int32

	// localGoAway indicates that we should stop
	// accepting futher connections. Must be first for alignment.
	localGoAway int32

	// nextStreamID is the next stream we should
	// send. This depends if we are a client/server.
	nextStreamID uint32

	// config holds our configuration
	config *Config

	// logger is used for our logs
	logger Logger

	// conn is the underlying connection
	conn io.ReadWriteCloser

	// bufRead is a buffered reader
	bufRead *bufio.Reader

	// pings is used to track inflight pings
	pings    map[uint32]chan struct{}
	pingID   uint32
	pingLock sync.Mutex

	// streams maps a stream id to a stream, and inflight has an entry
	// for any outgoing stream that has not yet been established. Both are
	// protected by streamLock.
	streams    map[uint32]*Stream
	inflight   map[uint32]struct{}
	streamLock sync.Mutex

	// synCh acts like a semaphore. It is sized to the AcceptBacklog which
	// is assumed to be symmetric between the client and server. This allows
	// the client to avoid exceeding the backlog and instead blocks the open.
	synCh chan struct{}

	// acceptCh is used to pass ready streams to the client
	acceptCh chan *Stream

	// sendCh is used to mark a stream as ready to send,
	// or to send a header out directly.
	sendCh        chan *sendReady
	controlCh     chan *sendReady
	interactiveCh chan *sendReady

	// recvDoneCh is closed when recv() exits to avoid a race
	// between stream registration and stream shutdown
	recvDoneCh chan struct{}
	sendDoneCh chan struct{}

	// shutdown is used to safely close a session
	shutdown        bool
	shutdownErr     error
	shutdownCh      chan struct{}
	shutdownLock    sync.Mutex
	shutdownErrLock sync.Mutex
}

// sendReady is used to either mark a stream as ready
// or to directly send a header
type sendReady struct {
	Hdr  []byte
	mu   sync.Mutex // Protects Body from unsafe reads.
	Body []byte
	Err  chan error
	// Only native, pre-application SYN/ACK headers can be dropped if a
	// cancelled operation has not begun writing. Never discard payload,
	// a window-credit update, FIN or RST.
	openCtx       context.Context
	openAbandoned atomic.Bool
}

// newSession is used to construct a new session
func newSession(config *Config, conn io.ReadWriteCloser, client bool) *Session {
	logger := config.Logger
	if logger == nil {
		logger = log.New(config.LogOutput, "", log.LstdFlags)
	}

	queueSize := config.SendQueueSize
	if queueSize == 0 {
		queueSize = 64
	}
	s := &Session{
		config:     config,
		logger:     logger,
		conn:       conn,
		bufRead:    bufio.NewReader(conn),
		pings:      make(map[uint32]chan struct{}),
		streams:    make(map[uint32]*Stream),
		inflight:   make(map[uint32]struct{}),
		synCh:      make(chan struct{}, config.AcceptBacklog),
		acceptCh:   make(chan *Stream, config.AcceptBacklog),
		sendCh:     make(chan *sendReady, queueSize),
		recvDoneCh: make(chan struct{}),
		sendDoneCh: make(chan struct{}),
		shutdownCh: make(chan struct{}),
	}
	if config.PriorityControl {
		s.controlCh = make(chan *sendReady, 32)
		s.interactiveCh = make(chan *sendReady, 16)
	}
	if client {
		s.nextStreamID = 1
	} else {
		s.nextStreamID = 2
	}
	go s.recv()
	go s.send()
	if config.EnableKeepAlive {
		go s.keepalive()
	}
	return s
}

// IsClosed does a safe check to see if we have shutdown
func (s *Session) IsClosed() bool {
	select {
	case <-s.shutdownCh:
		return true
	default:
		return false
	}
}

// CloseChan returns a read-only channel which is closed as
// soon as the session is closed.
func (s *Session) CloseChan() <-chan struct{} {
	return s.shutdownCh
}

// NumStreams returns the number of currently open streams
func (s *Session) NumStreams() int {
	s.streamLock.Lock()
	num := len(s.streams)
	s.streamLock.Unlock()
	return num
}

// Open is used to create a new stream as a net.Conn
func (s *Session) Open() (net.Conn, error) {
	conn, err := s.OpenStream()
	if err != nil {
		return nil, err
	}
	return conn, nil
}

// OpenStream is used to create a new stream
func (s *Session) OpenStream() (*Stream, error) {
	return s.OpenStreamWithContext(context.Background())
}

// OpenStreamWithContext bounds backlog admission and the SYN write.
func (s *Session) OpenStreamWithContext(ctx context.Context) (*Stream, error) {
	if s.IsClosed() {
		return nil, ErrSessionShutdown
	}
	if atomic.LoadInt32(&s.remoteGoAway) == 1 {
		return nil, ErrRemoteGoAway
	}

	// Block if we have too many inflight SYNs
	select {
	case s.synCh <- struct{}{}:
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-s.shutdownCh:
		return nil, ErrSessionShutdown
	}

GET_ID:
	// Get an ID, and check for stream exhaustion
	id := atomic.LoadUint32(&s.nextStreamID)
	if id >= math.MaxUint32-1 {
		<-s.synCh
		return nil, ErrStreamsExhausted
	}
	if !atomic.CompareAndSwapUint32(&s.nextStreamID, id, id+2) {
		goto GET_ID
	}

	// Register the stream
	stream := newStream(s, id, streamInit)
	s.streamLock.Lock()
	// A native carrier may have shut down after acquiring SYN credit.
	// Never register a stream in bookkeeping detached by Close.
	if s.config.ReleaseClosedSessionResources && s.IsClosed() {
		s.streamLock.Unlock()
		<-s.synCh
		stream.writeCancel()
		return nil, ErrSessionShutdown
	}
	s.streams[id] = stream
	s.inflight[id] = struct{}{}
	s.streamLock.Unlock()

	if s.config.StreamOpenTimeout > 0 {
		go s.setOpenTimeout(stream)
	}

	// Send the window update to create
	if err := stream.sendWindowUpdateContext(ctx); err != nil {
		// The SYN may already be queued. Reset only this stream, returning
		// its inflight credit and removing all local bookkeeping.
		// No application operation has been sent yet. Release local
		// bookkeeping immediately and queue the RST only within a small
		// cleanup budget rather than blocking a cancelled Open on a
		// congested session for its full connection-write timeout.
		cleanup, cancel := context.WithTimeout(context.Background(), 250*time.Millisecond)
		_ = stream.resetWithContext(cleanup)
		cancel()
		return nil, err
	}
	return stream, nil
}

// setOpenTimeout implements a timeout for streams that are opened but not established.
// If the StreamOpenTimeout is exceeded we assume the peer is unable to ACK,
// and close the session.
// The number of running timers is bounded by the capacity of the synCh.
func (s *Session) setOpenTimeout(stream *Stream) {
	timer := time.NewTimer(s.config.StreamOpenTimeout)
	defer timer.Stop()

	select {
	case <-stream.establishCh:
		return
	case <-s.shutdownCh:
		return
	case <-timer.C:
		// Timeout reached while waiting for ACK.
		// Close the session to force connection re-establishment.
		s.logger.Printf("[ERR] yamux: aborted stream open (destination=%s): %v", s.RemoteAddr().String(), ErrTimeout.err)
		if s.config.IsolateStreamOpenTimeout {
			_ = stream.Reset()
		} else {
			s.Close()
		}
	}
}

// Accept is used to block until the next available stream
// is ready to be accepted.
func (s *Session) Accept() (net.Conn, error) {
	conn, err := s.AcceptStream()
	if err != nil {
		return nil, err
	}
	return conn, err
}

// AcceptStream is used to block until the next available stream
// is ready to be accepted.
func (s *Session) AcceptStream() (*Stream, error) {
	select {
	case stream := <-s.acceptCh:
		if s.config.ReleaseClosedSessionResources && s.IsClosed() {
			return nil, s.shutdownErr
		}
		if err := stream.sendWindowUpdate(); err != nil {
			return nil, err
		}
		return stream, nil
	case <-s.shutdownCh:
		return nil, s.shutdownErr
	}
}

// AcceptStream is used to block until the next available stream
// is ready to be accepted.
func (s *Session) AcceptStreamWithContext(ctx context.Context) (*Stream, error) {
	for {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case stream := <-s.acceptCh:
			if s.config.ReleaseClosedSessionResources && s.IsClosed() {
				return nil, s.shutdownErr
			}
			// A remote RST can retire a queued stream before the engine
			// consumes acceptCh. Do not send an ACK/window update for a
			// dead stream or hand it to application admission.
			nativeAbort := s.config.ReleaseClosedSessionResources && s.config.IsolateStreamOpenTimeout
			if nativeAbort && stream.retiredBeforeAccept() {
				continue
			}
			ackCtx := ctx
			cancel := func() {}
			if s.config.IsolateStreamOpenTimeout && s.config.StreamOpenTimeout > 0 {
				// Don't let an abandoned new stream monopolize this
				// carrier's accept loop for its full write timeout.
				limit := s.config.StreamOpenTimeout / 2
				if limit < 100*time.Millisecond {
					limit = 100 * time.Millisecond
				}
				if limit > s.config.ConnectionWriteTimeout {
					limit = s.config.ConnectionWriteTimeout
				}
				ackCtx, cancel = context.WithTimeout(ctx, limit)
			}
			// A reset received while the ACK is queued/stalled must
			// stop this abandoned accept's wait immediately. Retain the
			// existing total ACK deadline for a genuinely live stream.
			stopAbort := func() bool { return false }
			if nativeAbort {
				// The normal native ACK already has its own deadline/cancel.
				// Only create a separate cancel when that deadline was disabled.
				if s.config.StreamOpenTimeout <= 0 {
					ackCtx, cancel = context.WithCancel(ctx)
				}
				stopAbort = context.AfterFunc(stream.writeCtx, cancel)
				if stream.writeCtx.Err() != nil {
					cancel()
				}
			}
			err := stream.sendWindowUpdateContext(ackCtx)
			stopAbort()
			cancel()
			if nativeAbort && stream.retiredBeforeAccept() {
				continue
			}
			if err != nil {
				if !s.config.IsolateStreamOpenTimeout {
					return nil, err
				}
				cleanup, stop := context.WithTimeout(context.Background(), 250*time.Millisecond)
				_ = stream.resetWithContext(cleanup)
				stop()
				if ctx.Err() != nil {
					return nil, ctx.Err()
				}
				select {
				case <-s.shutdownCh:
					return nil, s.shutdownErr
				default:
				}
				continue
			}
			return stream, nil
		case <-s.shutdownCh:
			return nil, s.shutdownErr
		}
	}
}

// Close is used to close the session and all streams.
// Attempts to send a GoAway before closing the connection.
func (s *Session) Close() error {
	s.shutdownLock.Lock()
	defer s.shutdownLock.Unlock()

	if s.shutdown {
		return nil
	}
	s.shutdown = true

	s.shutdownErrLock.Lock()
	if s.shutdownErr == nil {
		s.shutdownErr = ErrSessionShutdown
	}
	s.shutdownErrLock.Unlock()

	close(s.shutdownCh)

	s.conn.Close()
	<-s.recvDoneCh

	s.streamLock.Lock()
	streams := make([]*Stream, 0, len(s.streams))
	for _, stream := range s.streams {
		streams = append(streams, stream)
	}
	if s.config.ReleaseClosedSessionResources {
		// The receive loop has exited and concurrent opens are barred by
		// the shutdown check under streamLock. Keeping a single stream
		// alive to read buffered data must not pin all its retired siblings.
		s.streams = nil
		s.inflight = nil
	}
	s.streamLock.Unlock()
	for _, stream := range streams {
		stream.forceClose()
	}
	if s.config.ReleaseClosedSessionResources {
		// No new inbound stream can be queued after recvDoneCh closes.
		// Leave the channel open so concurrent Accept selects never receive nil.
		for len(s.acceptCh) > 0 {
			select {
			case <-s.acceptCh:
			default:
			}
		}
	}
	<-s.sendDoneCh
	return nil
}

// exitErr is used to handle an error that is causing the
// session to terminate.
func (s *Session) exitErr(err error) {
	s.shutdownErrLock.Lock()
	if s.shutdownErr == nil {
		s.shutdownErr = err
	}
	s.shutdownErrLock.Unlock()
	s.Close()
}

// GoAway can be used to prevent accepting further
// connections. It does not close the underlying conn.
func (s *Session) GoAway() error {
	return s.waitForSend(s.goAway(goAwayNormal), nil)
}

// goAway is used to send a goAway message
func (s *Session) goAway(reason uint32) header {
	atomic.SwapInt32(&s.localGoAway, 1)
	hdr := header(make([]byte, headerSize))
	hdr.encode(typeGoAway, 0, 0, reason)
	return hdr
}

// Ping is used to measure the RTT response time
func (s *Session) Ping() (time.Duration, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*s.config.ConnectionWriteTimeout)
	defer cancel()
	return s.PingContext(ctx)
}

// PingContext measures queueing plus actual response latency and always frees
// the ping ID, including a cancelled send. Native frames do not consume data slots.
func (s *Session) PingContext(ctx context.Context) (time.Duration, error) {
	ch := make(chan struct{})
	s.pingLock.Lock()
	id := s.pingID
	s.pingID++
	s.pings[id] = ch
	s.pingLock.Unlock()
	defer func() { s.pingLock.Lock(); delete(s.pings, id); s.pingLock.Unlock() }()
	hdr := header(make([]byte, headerSize))
	hdr.encode(typePing, flagSYN, 0, id)
	start := time.Now()
	if err := s.waitForSendErrContext(ctx, hdr, nil, make(chan error, 1)); err != nil {
		return 0, err
	}
	// Preserve the upstream response-time bound even if context permits more.
	timer := time.NewTimer(s.config.ConnectionWriteTimeout)
	defer timer.Stop()
	select {
	case <-ch:
		return time.Since(start), nil
	case <-timer.C:
		return 0, ErrTimeout
	case <-ctx.Done():
		return 0, ctx.Err()
	case <-s.shutdownCh:
		return 0, ErrSessionShutdown
	}
}

// keepalive is a long running goroutine that periodically does
// a ping to keep the connection alive.
func (s *Session) keepalive() {
	for {
		select {
		case <-time.After(s.config.KeepAliveInterval):
			_, err := s.Ping()
			if err != nil {
				if err != ErrSessionShutdown {
					s.logger.Printf("[ERR] yamux: keepalive failed: %v", err)
					s.exitErr(ErrKeepAliveTimeout)
				}
				return
			}
		case <-s.shutdownCh:
			return
		}
	}
}

// waitForSendErr waits to send a header, checking for a potential shutdown
func (s *Session) waitForSend(hdr header, body []byte) error {
	errCh := make(chan error, 1)
	return s.waitForSendErr(hdr, body, errCh)
}

// waitForSendErr waits to send a header with optional data, checking for a
// potential shutdown. Since there's the expectation that sends can happen
// in a timely manner, we enforce the connection write timeout here.
func (s *Session) waitForSendErr(hdr header, body []byte, errCh chan error) error {
	return s.waitForSendErrContext(context.Background(), hdr, body, errCh)
}

// Only independent control frames may overtake queued data. FIN, RST and SYN
// retain FIFO ordering so the peer sees each stream's lifecycle correctly.
func (s *Session) sendQueue(hdr header, bodyLen int) chan *sendReady {
	if s.controlCh != nil && (hdr.MsgType() == typePing ||
		(hdr.MsgType() == typeWindowUpdate && (hdr.Flags() == 0 || hdr.Flags() == flagACK))) {
		return s.controlCh
	}
	// A SYN is completed before Open returns; small data frames are
	// serialized per stream by sendLock, so earlier writes have finished.
	// Keep them separate from native control frames and from bulk payloads.
	// FIN takes sendLock before queueing, so prior data writes have finished.
	// RST follows any queued SYN in this same fast queue and may
	// intentionally discard queued data after an abort.
	if s.interactiveCh != nil && (hdr.MsgType() == typeWindowUpdate && (hdr.Flags() == flagSYN || hdr.Flags() == flagRST || hdr.Flags() == flagFIN) ||
		hdr.MsgType() == typeData && hdr.Flags() == 0 && bodyLen > 0 && bodyLen <= 1024) {
		return s.interactiveCh
	}
	return s.sendCh
}

func (s *Session) waitForSendErrContext(ctx context.Context, hdr header, body []byte, errCh chan error) error {
	return s.waitForSendErrClass(ctx, hdr, body, errCh, false)
}
func (s *Session) dataWriteQueue(hdr header, bodyLen int, interactive bool) chan *sendReady {
	if interactive && s.interactiveCh != nil && hdr.MsgType() == typeData && hdr.Flags() == 0 && bodyLen > 0 && bodyLen <= 4128 {
		return s.interactiveCh
	}
	return s.sendQueue(hdr, bodyLen)
}
func (s *Session) waitForSendErrClass(ctx context.Context, hdr header, body []byte, errCh chan error, interactive bool) error {
	t := timerPool.Get()
	timer := t.(*time.Timer)
	timer.Reset(s.config.ConnectionWriteTimeout)
	defer func() {
		timer.Stop()
		select {
		case <-timer.C:
		default:
		}
		timerPool.Put(t)
	}()

	ready := &sendReady{Hdr: hdr, Body: body, Err: errCh}
	if s.config.ReleaseClosedSessionResources && s.config.IsolateStreamOpenTimeout && body == nil && hdr.MsgType() == typeWindowUpdate && (hdr.Flags() == flagSYN || hdr.Flags() == flagACK) {
		ready.openCtx = ctx
	}
	select {
	case s.dataWriteQueue(hdr, len(body), interactive) <- ready:
	case <-ctx.Done():
		return ctx.Err()
	case <-s.shutdownCh:
		return ErrSessionShutdown
	case <-timer.C:
		return ErrConnectionWriteTimeout
	}

	bodyCopy := func() {
		if body == nil {
			return // A nil body is ignored.
		}

		// In the event of session shutdown or connection write timeout,
		// we need to prevent `send` from reading the body buffer after
		// returning from this function since the caller may re-use the
		// underlying array.
		ready.mu.Lock()
		defer ready.mu.Unlock()

		if ready.Body == nil {
			return // Body was already copied in `send`.
		}
		newBody := make([]byte, len(body))
		copy(newBody, body)
		ready.Body = newBody
	}

	select {
	case err := <-errCh:
		return err
	case <-ctx.Done():
		if ready.openCtx != nil {
			ready.openAbandoned.Store(true)
		}
		bodyCopy()
		return ctx.Err()
	case <-s.shutdownCh:
		bodyCopy()
		return ErrSessionShutdown
	case <-timer.C:
		if ready.openCtx != nil {
			ready.openAbandoned.Store(true)
		}
		bodyCopy()
		return ErrConnectionWriteTimeout
	}
}

// sendNoWait does a send without waiting. Since there's the expectation that
// the send happens right here, we enforce the connection write timeout if we
// can't queue the header to be sent.
func (s *Session) sendNoWait(hdr header) error {
	return s.sendNoWaitContext(context.Background(), hdr)
}
func (s *Session) sendNoWaitContext(ctx context.Context, hdr header) error {
	t := timerPool.Get()
	timer := t.(*time.Timer)
	timer.Reset(s.config.ConnectionWriteTimeout)
	defer func() {
		timer.Stop()
		select {
		case <-timer.C:
		default:
		}
		timerPool.Put(t)
	}()

	select {
	case s.sendQueue(hdr, 0) <- &sendReady{Hdr: hdr}:
		return nil
	case <-s.shutdownCh:
		return ErrSessionShutdown
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return ErrConnectionWriteTimeout
	}
}

// send is a long running goroutine that sends data
func (s *Session) send() {
	if err := s.sendLoop(); err != nil {
		s.exitErr(err)
	}
}

func (s *Session) nextReady(priorityRun, controlRun *int) *sendReady {
	// Even a flood of valid short frames cannot starve the bulk queue.
	if *priorityRun >= 8 {
		select {
		case ready := <-s.sendCh:
			*priorityRun = 0
			return ready
		default:
		}
	}
	// Keep native interactive OPEN/RST frames from starving under a
	// continuous flow of window-credit updates. Existing bulk fairness
	// remains intact; at most four control frames before a ready
	// interactive frame gets a turn, without changing FIFO class order.
	if s.config.ReleaseClosedSessionResources && *controlRun >= 4 {
		select {
		case ready := <-s.interactiveCh:
			*priorityRun++
			*controlRun = 0
			return ready
		default:
		}
	}
	// Independent mux health and window credit normally get first chance.
	select {
	case ready := <-s.controlCh:
		*priorityRun++
		if *controlRun < 4 {
			*controlRun++
		}
		return ready
	default:
	}
	select {
	case ready := <-s.interactiveCh:
		*priorityRun++
		*controlRun = 0
		return ready
	default:
	}
	select {
	case ready := <-s.controlCh:
		*priorityRun++
		if *controlRun < 4 {
			*controlRun++
		}
		return ready
	case ready := <-s.interactiveCh:
		*priorityRun++
		*controlRun = 0
		return ready
	case ready := <-s.sendCh:
		*priorityRun = 0
		return ready
	case <-s.shutdownCh:
		return nil
	}
}

func (s *Session) sendLoop() error {
	defer close(s.sendDoneCh)
	var frame bytes.Buffer
	priorityRun, controlRun := 0, 0
	for {
		select {
		case <-s.shutdownCh:
			return nil
		default:
		}
		ready := s.nextReady(&priorityRun, &controlRun)
		if ready == nil {
			return nil
		}
		// An OPEN that expired while waiting in the bounded queue should
		// not create a ghost stream at the peer after the link recovers.
		// Once writing starts we finish the frame for wire integrity.
		if ready.openCtx != nil {
			err := ready.openCtx.Err()
			if err == nil && ready.openAbandoned.Load() {
				err = ErrConnectionWriteTimeout
			}
			if err != nil {
				asyncSendErr(ready.Err, err)
				continue
			}
		}
		// One contiguous frame avoids a separate encrypted/TLS record and
		// syscall for each 12-byte header. Header flags and data wire bytes
		// are unchanged; copy before allowing timed-out borrowers to reuse memory.
		frame.Reset()
		if ready.Hdr != nil {
			_, _ = frame.Write(ready.Hdr)
		}
		ready.mu.Lock()
		if ready.Body != nil {
			_, _ = frame.Write(ready.Body)
			ready.Body = nil
		}
		ready.mu.Unlock()
		if frame.Len() > 0 {
			payload := frame.Bytes()
			for len(payload) > 0 {
				n, err := s.conn.Write(payload)
				if err != nil {
					s.logger.Printf("[ERR] yamux: Failed to write frame: %v", err)
					asyncSendErr(ready.Err, err)
					return err
				}
				if n <= 0 || n > len(payload) {
					asyncSendErr(ready.Err, io.ErrShortWrite)
					return io.ErrShortWrite
				}
				payload = payload[n:]
			}
		}
		asyncSendErr(ready.Err, nil)
	}
}

// recv is a long running goroutine that accepts new data
func (s *Session) recv() {
	if err := s.recvLoop(); err != nil {
		s.exitErr(err)
	}
}

// Ensure that the index of the handler (typeData/typeWindowUpdate/etc) matches the message type
var (
	handlers = []func(*Session, header) error{
		typeData:         (*Session).handleStreamMessage,
		typeWindowUpdate: (*Session).handleStreamMessage,
		typePing:         (*Session).handlePing,
		typeGoAway:       (*Session).handleGoAway,
	}
)

// recvLoop continues to receive data until a fatal error is encountered
func (s *Session) recvLoop() error {
	defer close(s.recvDoneCh)
	hdr := header(make([]byte, headerSize))
	for {
		// Read the header
		if _, err := io.ReadFull(s.bufRead, hdr); err != nil {
			if err != io.EOF && !strings.Contains(err.Error(), "closed") && !strings.Contains(err.Error(), "reset by peer") {
				s.logger.Printf("[ERR] yamux: Failed to read header: %v", err)
			}
			return err
		}

		// Verify the version
		if hdr.Version() != protoVersion {
			s.logger.Printf("[ERR] yamux: Invalid protocol version: %d", hdr.Version())
			return ErrInvalidVersion
		}

		mt := hdr.MsgType()
		if mt < typeData || mt > typeGoAway {
			return ErrInvalidMsgType
		}

		if err := handlers[mt](s, hdr); err != nil {
			return err
		}
	}
}

// handleStreamMessage handles either a data or window update frame
func (s *Session) handleStreamMessage(hdr header) error {
	// Check for a new stream creation
	id := hdr.StreamID()
	flags := hdr.Flags()
	if flags&flagSYN == flagSYN {
		if err := s.incomingStream(id); err != nil {
			return err
		}
	}

	// Get the stream
	s.streamLock.Lock()
	stream := s.streams[id]
	s.streamLock.Unlock()

	// If we do not have a stream, likely we sent a RST
	if stream == nil {
		// Drain any data on the wire
		if hdr.MsgType() == typeData && hdr.Length() > 0 {
			s.logger.Printf("[WARN] yamux: Discarding data for stream: %d", id)
			if _, err := io.CopyN(ioutil.Discard, s.bufRead, int64(hdr.Length())); err != nil {
				s.logger.Printf("[ERR] yamux: Failed to discard data: %v", err)
				return nil
			}
		} else {
			s.logger.Printf("[WARN] yamux: frame for missing stream: %v", hdr)
		}
		return nil
	}

	// Check if this is a window update
	if hdr.MsgType() == typeWindowUpdate {
		if err := stream.incrSendWindow(hdr, flags); err != nil {
			if sendErr := s.sendNoWait(s.goAway(goAwayProtoErr)); sendErr != nil {
				s.logger.Printf("[WARN] yamux: failed to send go away: %v", sendErr)
			}
			return err
		}
		return nil
	}

	// Read the new data
	if err := stream.readData(hdr, flags, s.bufRead); err != nil {
		if sendErr := s.sendNoWait(s.goAway(goAwayProtoErr)); sendErr != nil {
			s.logger.Printf("[WARN] yamux: failed to send go away: %v", sendErr)
		}
		return err
	}
	return nil
}

// handlePing is invokde for a typePing frame
func (s *Session) handlePing(hdr header) error {
	flags := hdr.Flags()
	pingID := hdr.Length()

	// Check if this is a query, respond back in a separate context so we
	// don't interfere with the receiving thread blocking for the write.
	if flags&flagSYN == flagSYN {
		go func() {
			hdr := header(make([]byte, headerSize))
			hdr.encode(typePing, flagACK, 0, pingID)
			if err := s.sendNoWait(hdr); err != nil {
				s.logger.Printf("[WARN] yamux: failed to send ping reply: %v", err)
			}
		}()
		return nil
	}

	// Handle a response
	s.pingLock.Lock()
	ch := s.pings[pingID]
	if ch != nil {
		delete(s.pings, pingID)
		close(ch)
	}
	s.pingLock.Unlock()
	return nil
}

// handleGoAway is invokde for a typeGoAway frame
func (s *Session) handleGoAway(hdr header) error {
	code := hdr.Length()
	switch code {
	case goAwayNormal:
		atomic.SwapInt32(&s.remoteGoAway, 1)
	case goAwayProtoErr:
		s.logger.Printf("[ERR] yamux: received protocol error go away")
		return fmt.Errorf("yamux protocol error")
	case goAwayInternalErr:
		s.logger.Printf("[ERR] yamux: received internal error go away")
		return fmt.Errorf("remote yamux internal error")
	default:
		s.logger.Printf("[ERR] yamux: received unexpected go away")
		return fmt.Errorf("unexpected go away received")
	}
	return nil
}

// incomingStream is used to create a new incoming stream
func (s *Session) incomingStream(id uint32) error {
	// Reject immediately if we are doing a go away
	if atomic.LoadInt32(&s.localGoAway) == 1 {
		hdr := header(make([]byte, headerSize))
		hdr.encode(typeWindowUpdate, flagRST, id, 0)
		return s.sendNoWait(hdr)
	}

	// Allocate a new stream
	stream := newStream(s, id, streamSYNReceived)

	s.streamLock.Lock()

	// Check if stream already exists
	if _, ok := s.streams[id]; ok {
		s.streamLock.Unlock()
		s.logger.Printf("[ERR] yamux: duplicate stream declared")
		if sendErr := s.sendNoWait(s.goAway(goAwayProtoErr)); sendErr != nil {
			s.logger.Printf("[WARN] yamux: failed to send go away: %v", sendErr)
		}
		return ErrDuplicateStream
	}

	// Register the stream
	s.streams[id] = stream

	// Check if we've exceeded the backlog
	select {
	case s.acceptCh <- stream:
		s.streamLock.Unlock()
		return nil
	default:
		// Backlog exceeded! RST the stream
		s.logger.Printf("[WARN] yamux: backlog exceeded, forcing connection reset")
		delete(s.streams, id)
		s.streamLock.Unlock()
		stream.forceClose()
		hdr := header(make([]byte, headerSize))
		hdr.encode(typeWindowUpdate, flagRST, id, 0)
		if !s.config.IsolateStreamOpenTimeout {
			return s.sendNoWait(hdr)
		}
		// Backlog refusal is a per-stream event. Do not hold the map
		// lock while a carrier writer is stalled, or reset all active
		// streams because a rejection frame cannot be queued promptly.
		ctx, cancel := context.WithTimeout(context.Background(), 250*time.Millisecond)
		err := s.sendNoWaitContext(ctx, hdr)
		cancel()
		if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, ErrConnectionWriteTimeout) {
			return nil
		}
		return err
	}
}

// closeStream is used to close a stream once both sides have
// issued a close. If there was an in-flight SYN and the stream
// was not yet established, then this will give the credit back.
func (s *Session) closeStream(id uint32) {
	s.streamLock.Lock()
	if _, ok := s.inflight[id]; ok {
		delete(s.inflight, id)
		select {
		case <-s.synCh:
		default:
			s.logger.Printf("[ERR] yamux: SYN tracking out of sync")
		}
	}
	delete(s.streams, id)
	s.streamLock.Unlock()
}

// establishStream is used to mark a stream that was in the
// SYN Sent state as established.
func (s *Session) establishStream(id uint32) {
	s.streamLock.Lock()
	if _, ok := s.inflight[id]; ok {
		delete(s.inflight, id)
		select {
		case <-s.synCh:
		default:
			s.logger.Printf("[ERR] yamux: established stream without inflight SYN (didn't have semaphore)")
		}
	}
	// A late ACK after a local reset has no pending SYN credit to release.
	s.streamLock.Unlock()
}
