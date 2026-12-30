package yamux

import (
	"bytes"
	"context"
	"errors"
	"io"
	"sync"
	"sync/atomic"
	"time"
)

type streamState int

const (
	streamInit streamState = iota
	streamSYNSent
	streamSYNReceived
	streamEstablished
	streamLocalClose
	streamRemoteClose
	streamClosed
	streamReset
)

// Stream is used to represent a logical stream
// within a session.
type Stream struct {
	recvWindow uint32
	sendWindow uint32

	id      uint32
	session *Session

	state     streamState
	stateLock sync.Mutex

	recvBuf  *bytes.Buffer
	recvLock sync.Mutex

	controlHdr     header
	controlErr     chan error
	controlHdrLock sync.Mutex

	sendHdr     header
	sendErr     chan error
	sendLock    sync.Mutex
	writeCtx    context.Context
	writeCancel context.CancelFunc

	recvNotifyCh chan struct{}
	sendNotifyCh chan struct{}

	readDeadline  atomic.Value // time.Time
	writeDeadline atomic.Value // time.Time

	// Establishment/closure is a one-shot broadcast. Both the open timer
	// and a caller waiting for the peer ACK must observe the same event.
	establishCh   chan struct{}
	establishOnce sync.Once

	// closeTimer is set with stateLock held to honor the StreamCloseTimeout
	// setting on Session.
	closeTimer *time.Timer
}

// newStream is used to construct a new stream within
// a given session for an ID
func newStream(session *Session, id uint32, state streamState) *Stream {
	s := &Stream{
		id:           id,
		session:      session,
		state:        state,
		controlHdr:   header(make([]byte, headerSize)),
		controlErr:   make(chan error, 1),
		sendHdr:      header(make([]byte, headerSize)),
		sendErr:      make(chan error, 1),
		recvWindow:   initialStreamWindow,
		sendWindow:   initialStreamWindow,
		recvNotifyCh: make(chan struct{}, 1),
		sendNotifyCh: make(chan struct{}, 1),
		establishCh:  make(chan struct{}),
	}
	s.writeCtx, s.writeCancel = context.WithCancel(context.Background())
	s.readDeadline.Store(time.Time{})
	s.writeDeadline.Store(time.Time{})
	return s
}

// Session returns the associated stream session
func (s *Stream) Session() *Session {
	return s.session
}

// StreamID returns the ID of this stream
func (s *Stream) StreamID() uint32 {
	return s.id
}

// WaitEstablished waits for the peer's existing mux ACK, not merely the
// local SYN write. It sends no operation or payload and can therefore be
// abandoned safely before selecting a different authenticated carrier.
func (s *Stream) WaitEstablished(ctx context.Context) error {
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-s.session.shutdownCh:
		return ErrSessionShutdown
	case <-s.establishCh:
		s.stateLock.Lock()
		defer s.stateLock.Unlock()
		if s.state == streamEstablished {
			return nil
		}
		if s.state == streamReset {
			return ErrConnectionReset
		}
		return ErrStreamClosed
	}
}

// A remote FIN alone is a valid half-close, including before Accept.
// Only terminal reset/closed states are abandoned incoming streams.
func (s *Stream) retiredBeforeAccept() bool {
	s.stateLock.Lock()
	defer s.stateLock.Unlock()
	return s.state == streamReset || s.state == streamClosed
}

func (s *Stream) signalEstablishment() { s.establishOnce.Do(func() { close(s.establishCh) }) }

// Read is used to read from the stream
func (s *Stream) Read(b []byte) (n int, err error) {
	defer asyncNotify(s.recvNotifyCh)
START:

	// If the stream is closed and there's no data buffered, return EOF
	s.stateLock.Lock()
	switch s.state {
	case streamLocalClose:
		// LocalClose only prohibits further local writes. Handle reads normally.
	case streamRemoteClose:
		fallthrough
	case streamClosed:
		s.recvLock.Lock()
		if s.recvBuf == nil || s.recvBuf.Len() == 0 {
			s.recvLock.Unlock()
			s.stateLock.Unlock()
			return 0, io.EOF
		}
		s.recvLock.Unlock()
	case streamReset:
		s.stateLock.Unlock()
		return 0, ErrConnectionReset
	}
	s.stateLock.Unlock()

	// If there is no data available, block
	s.recvLock.Lock()
	if s.recvBuf == nil || s.recvBuf.Len() == 0 {
		// All receive frames have completed before recvDoneCh closes.
		// Never spin on shutdownCh while Session.Close is retiring streams.
		select {
		case <-s.session.recvDoneCh:
			s.recvLock.Unlock()
			return 0, io.EOF
		default:
		}
		s.recvLock.Unlock()
		goto WAIT
	}

	// Read any bytes
	n, _ = s.recvBuf.Read(b)
	s.recvLock.Unlock()

	// Send a window update potentially
	err = s.sendWindowUpdate()
	if err == ErrSessionShutdown {
		err = nil
	}
	return n, err

WAIT:
	var timeout <-chan time.Time
	var timer *time.Timer
	readDeadline := s.readDeadline.Load().(time.Time)
	if !readDeadline.IsZero() {
		delay := time.Until(readDeadline)
		timer = time.NewTimer(delay)
		timeout = timer.C
	}
	select {
	case <-s.session.recvDoneCh:
	case <-s.recvNotifyCh:
	case <-timeout:
		return 0, ErrTimeout
	}
	if timer != nil {
		if !timer.Stop() {
			<-timeout
		}
	}
	goto START
}

// Write is used to write to the stream
func (s *Stream) Write(b []byte) (n int, err error) { return s.writeClass(b, false) }

// WriteInteractive is a local scheduling hint for bounded DATA only; it
// changes neither framing nor stream ordering and cannot prioritize bulk.
func (s *Stream) WriteInteractive(b []byte) (n int, err error) {
	return s.writeClass(b, len(b) <= 4128)
}
func (s *Stream) writeClass(b []byte, interactive bool) (n int, err error) {
	s.sendLock.Lock()
	defer s.sendLock.Unlock()
	total := 0
	for total < len(b) {
		n, err := s.write(b[total:], interactive)
		total += n
		if err != nil {
			return total, err
		}
	}
	return total, nil
}

// write is used to write to the stream, may return on
// a short write.
func (s *Stream) write(b []byte, interactive bool) (n int, err error) {
	var flags uint16
	var max uint32
	var body []byte
	var sendCtx context.Context
	var cancel context.CancelFunc
START:
	s.stateLock.Lock()
	switch s.state {
	case streamLocalClose:
		fallthrough
	case streamClosed:
		s.stateLock.Unlock()
		return 0, ErrStreamClosed
	case streamReset:
		s.stateLock.Unlock()
		return 0, ErrConnectionReset
	}
	s.stateLock.Unlock()

	// If there is no data available, block
	window := atomic.LoadUint32(&s.sendWindow)
	if window == 0 {
		goto WAIT
	}

	// Determine the flags if any
	flags = s.sendFlags()

	// Send up to our send window
	max = min(window, uint32(len(b)))
	if limit := s.session.config.MaxFramePayload; limit > 0 {
		max = min(max, limit)
	}
	body = b[:max]

	// Send the header
	s.sendHdr.encode(typeData, flags, s.id, max)
	// A stream's write deadline must also cover waiting for the carrier
	// writer, not only waiting for window credit. In particular a tiny
	// backend confirmation must not wait for the full session timeout.
	sendCtx = s.writeCtx
	cancel = func() {}
	if deadline := s.writeDeadline.Load().(time.Time); !deadline.IsZero() {
		sendCtx, cancel = context.WithDeadline(sendCtx, deadline)
	}
	err = s.session.waitForSendErrClass(sendCtx, s.sendHdr, body, s.sendErr, interactive)
	cancel()
	if err != nil {
		if errors.Is(err, ErrSessionShutdown) || errors.Is(err, ErrConnectionWriteTimeout) ||
			errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
			// A queued frame may still own the old header/response channel.
			s.sendHdr = header(make([]byte, headerSize))
			s.sendErr = make(chan error, 1)
		}
		if errors.Is(err, context.DeadlineExceeded) {
			return 0, ErrTimeout
		}
		if errors.Is(err, context.Canceled) && s.writeCtx.Err() != nil {
			if s.session.IsClosed() {
				return 0, ErrSessionShutdown
			}
			return 0, ErrConnectionReset
		}
		return 0, err
	}

	// Reduce our send window
	atomic.AddUint32(&s.sendWindow, ^uint32(max-1))

	// Unlock
	return int(max), err

WAIT:
	var timeout <-chan time.Time
	var timer *time.Timer
	writeDeadline := s.writeDeadline.Load().(time.Time)
	if !writeDeadline.IsZero() {
		delay := time.Until(writeDeadline)
		timer = time.NewTimer(delay)
		timeout = timer.C
	}
	select {
	case <-s.session.shutdownCh:
		if timer != nil {
			timer.Stop()
		}
		return 0, ErrSessionShutdown
	case <-s.sendNotifyCh:
	case <-timeout:
		return 0, ErrTimeout
	}
	if timer != nil {
		if !timer.Stop() {
			<-timeout
		}
	}
	goto START
}

// sendFlags determines any flags that are appropriate
// based on the current stream state
func (s *Stream) sendFlags() uint16 {
	s.stateLock.Lock()
	defer s.stateLock.Unlock()
	var flags uint16
	switch s.state {
	case streamInit:
		flags |= flagSYN
		s.state = streamSYNSent
	case streamSYNReceived:
		flags |= flagACK
		s.state = streamEstablished
	}
	return flags
}

// sendWindowUpdate potentially sends a window update enabling
// further writes to take place. Must be invoked with the lock.
func (s *Stream) sendWindowUpdate() error {
	err := s.sendWindowUpdateContext(s.writeCtx)
	if errors.Is(err, context.Canceled) && s.writeCtx.Err() != nil {
		if s.session.IsClosed() {
			return ErrSessionShutdown
		}
		return ErrConnectionReset
	}
	return err
}
func (s *Stream) sendWindowUpdateContext(ctx context.Context) error {
	s.controlHdrLock.Lock()
	defer s.controlHdrLock.Unlock()

	// Determine the delta update
	max := s.session.config.MaxStreamWindowSize
	var bufLen uint32
	s.recvLock.Lock()
	if s.recvBuf != nil {
		bufLen = uint32(s.recvBuf.Len())
	}
	delta := (max - bufLen) - s.recvWindow

	// Determine the flags if any
	flags := s.sendFlags()

	// Check if we can omit the update
	if delta < (max/2) && flags == 0 {
		s.recvLock.Unlock()
		return nil
	}

	// Update our window
	s.recvWindow += delta
	s.recvLock.Unlock()

	// Send the header
	s.controlHdr.encode(typeWindowUpdate, flags, s.id, delta)
	if err := s.session.waitForSendErrContext(ctx, s.controlHdr, nil, s.controlErr); err != nil {
		// Any cancelled wait may leave a ready frame; never reuse its header or
		// result channel for the next operation.
		s.controlHdr = header(make([]byte, headerSize))
		s.controlErr = make(chan error, 1)
		return err
	}
	return nil
}

// sendClose is used to send a FIN
func (s *Stream) sendClose() error {
	if s.session.config.PriorityControl {
		// With the fast control queue enabled, serialize FIN after every
		// already-started write (including a small interactive frame).
		s.sendLock.Lock()
		defer s.sendLock.Unlock()
	}
	s.controlHdrLock.Lock()
	defer s.controlHdrLock.Unlock()

	flags := s.sendFlags()
	flags |= flagFIN
	s.controlHdr.encode(typeWindowUpdate, flags, s.id, 0)
	if err := s.session.waitForSendErr(s.controlHdr, nil, s.controlErr); err != nil {
		if errors.Is(err, ErrSessionShutdown) || errors.Is(err, ErrConnectionWriteTimeout) {
			// Message left in ready queue, header re-use is unsafe.
			s.controlHdr = header(make([]byte, headerSize))
			s.controlErr = make(chan error, 1)
		}
		return err
	}
	return nil
}

// Close is used to close the stream
func (s *Stream) Close() error {
	return s.close(true)
}

// CloseWrite sends FIN without a wall-clock close timeout. Callers must bound
// remaining inactivity and call Reset on cancellation. A transparent TCP
// bridge may have a long-lived response after the local writer finishes.
func (s *Stream) CloseWrite() error {
	return s.close(false)
}

func (s *Stream) close(useTimeout bool) error {
	closeStream := false
	s.stateLock.Lock()
	switch s.state {
	// Opened means we need to signal a close
	case streamSYNSent:
		fallthrough
	case streamSYNReceived:
		fallthrough
	case streamEstablished:
		s.state = streamLocalClose
		goto SEND_CLOSE

	case streamLocalClose:
	case streamRemoteClose:
		s.state = streamClosed
		closeStream = true
		goto SEND_CLOSE

	case streamClosed:
	case streamReset:
	default:
		panic("unhandled state")
	}
	s.stateLock.Unlock()
	return nil
SEND_CLOSE:
	// This shouldn't happen (the more realistic scenario to cancel the
	// timer is via processFlags) but just in case this ever happens, we
	// cancel the timer to prevent dangling timers.
	if s.closeTimer != nil {
		s.closeTimer.Stop()
		s.closeTimer = nil
	}

	// If we have a StreamCloseTimeout set we start the timeout timer.
	// We do this only if we're not already closing the stream since that
	// means this was a graceful close.
	//
	// This prevents memory leaks if one side (this side) closes and the
	// remote side poorly behaves and never responds with a FIN to complete
	// the close. After the specified timeout, we clean our resources up no
	// matter what.
	if useTimeout && !closeStream && s.session.config.StreamCloseTimeout > 0 {
		s.closeTimer = time.AfterFunc(
			s.session.config.StreamCloseTimeout, s.closeTimeout)
	}

	s.stateLock.Unlock()
	// Wake a write blocked on flow credit before sendClose takes sendLock.
	s.notifyWaiting()
	closeErr := s.sendClose()
	if closeStream {
		s.session.closeStream(s.id)
	}
	// CloseWrite is used by the transparent TCP bridge. If FIN did not
	// reach the carrier, the bridge must not treat it as a clean EOF and
	// hold a stale stream waiting for a response. Preserve the existing
	// best-effort Close behavior for callers doing final cleanup.
	if !useTimeout {
		return closeErr
	}
	return nil
}

// Reset aborts exactly this stream with the existing yamux RST wire signal.
func (s *Stream) Reset() error { return s.resetWithContext(context.Background()) }

// ResetContext bounds the cleanup of an unacknowledged, unused stream.
func (s *Stream) ResetContext(ctx context.Context) error { return s.resetWithContext(ctx) }
func (s *Stream) resetWithContext(ctx context.Context) error {
	s.stateLock.Lock()
	if s.state == streamReset || s.state == streamClosed {
		s.stateLock.Unlock()
		return nil
	}
	s.state = streamReset
	s.writeCancel()
	if s.closeTimer != nil {
		s.closeTimer.Stop()
		s.closeTimer = nil
	}
	s.notifyWaiting()
	s.stateLock.Unlock()
	// Session.Close takes streamLock before stream state locks. Never
	// hold the latter while acquiring the former.
	s.session.closeStream(s.id)

	s.sendLock.Lock()
	defer s.sendLock.Unlock()
	hdr := header(make([]byte, headerSize))
	hdr.encode(typeWindowUpdate, flagRST, s.id, 0)
	return s.session.sendNoWaitContext(ctx, hdr)
}

// closeTimeout is called after StreamCloseTimeout during a close to
// close this stream.
func (s *Stream) closeTimeout() {
	// Close our side forcibly
	s.forceClose()

	// Free the stream from the session map
	s.session.closeStream(s.id)

	// Send a RST so the remote side closes too.
	s.sendLock.Lock()
	defer s.sendLock.Unlock()
	hdr := header(make([]byte, headerSize))
	hdr.encode(typeWindowUpdate, flagRST, s.id, 0)
	_ = s.session.sendNoWait(hdr)
}

// forceClose is used for when the session is exiting
func (s *Stream) forceClose() {
	s.stateLock.Lock()
	s.state = streamClosed
	s.writeCancel()
	if s.session.config.ReleaseClosedSessionResources && s.closeTimer != nil {
		// The carrier (or close timeout itself) already retired this
		// stream. Do not retain it until another close callback fires.
		s.closeTimer.Stop()
		s.closeTimer = nil
	}
	s.stateLock.Unlock()
	s.notifyWaiting()
}

// processFlags is used to update the state of the stream
// based on set flags, if any. Lock must be held
func (s *Stream) processFlags(flags uint16) error {
	s.stateLock.Lock()
	defer s.stateLock.Unlock()

	// The receive loop may have looked up this stream just before a reset,
	// graceful close or local close timeout removed it. A retired stream's
	// late FIN/ACK is not a carrier protocol error.
	if s.state == streamReset || s.state == streamClosed {
		return nil
	}

	// Close the stream without holding the state lock
	closeStream := false
	defer func() {
		if closeStream {
			if s.closeTimer != nil {
				// Stop our close timeout timer since we gracefully closed
				s.closeTimer.Stop()
				if s.session.config.ReleaseClosedSessionResources {
					s.closeTimer = nil
				}
			}

			s.session.closeStream(s.id)
		}
	}()

	if flags&flagACK == flagACK {
		if s.state == streamSYNSent {
			s.state = streamEstablished
		}
		s.signalEstablishment()
		s.session.establishStream(s.id)
	}
	if flags&flagFIN == flagFIN {
		switch s.state {
		case streamSYNSent:
			fallthrough
		case streamSYNReceived:
			fallthrough
		case streamEstablished:
			s.state = streamRemoteClose
			s.notifyWaiting()
		case streamLocalClose:
			s.state = streamClosed
			closeStream = true
			s.notifyWaiting()
		default:
			s.session.logger.Printf("[ERR] yamux: unexpected FIN flag in state %d", s.state)
			return ErrUnexpectedFlag
		}
	}
	if flags&flagRST == flagRST {
		s.state = streamReset
		s.writeCancel()
		closeStream = true
		s.notifyWaiting()
	}
	return nil
}

// notifyWaiting notifies all the waiting channels
func (s *Stream) notifyWaiting() {
	asyncNotify(s.recvNotifyCh)
	asyncNotify(s.sendNotifyCh)
	s.signalEstablishment()
}

// incrSendWindow updates the size of our send window
func (s *Stream) incrSendWindow(hdr header, flags uint16) error {
	if err := s.processFlags(flags); err != nil {
		return err
	}

	// Increase window, unblock a sender
	atomic.AddUint32(&s.sendWindow, hdr.Length())
	asyncNotify(s.sendNotifyCh)
	return nil
}

// readData is used to handle a data frame
func (s *Stream) readData(hdr header, flags uint16, conn io.Reader) error {
	if err := s.processFlags(flags); err != nil {
		return err
	}

	// Check that our recv window is not exceeded
	length := hdr.Length()
	if length == 0 {
		return nil
	}

	// Wrap in a limited reader
	conn = &io.LimitedReader{R: conn, N: int64(length)}

	// Copy into buffer
	s.recvLock.Lock()

	if length > s.recvWindow {
		s.session.logger.Printf("[ERR] yamux: receive window exceeded (stream: %d, remain: %d, recv: %d)", s.id, s.recvWindow, length)
		s.recvLock.Unlock()
		return ErrRecvWindowExceeded
	}

	if s.recvBuf == nil {
		// bytes.Buffer.ReadFrom reserves MinRead bytes even if the limited
		// reader has reached EOF. For native full-frame traffic, reserve
		// that small headroom once to avoid doubling the first buffer.
		capacity := int(length)
		if s.session.config.ReserveFrameHeadroom && length >= 4096 {
			capacity += bytes.MinRead
		}
		s.recvBuf = bytes.NewBuffer(make([]byte, 0, capacity))
	}
	if s.session.config.ReserveFrameHeadroom && length >= 4096 {
		// The operation header can have initialized a smaller buffer. Reserve
		// just enough for this large frame plus ReadFrom's EOF scratch space.
		s.recvBuf.Grow(int(length) + bytes.MinRead)
	}
	copiedLength, err := io.Copy(s.recvBuf, conn)
	if err != nil {
		s.session.logger.Printf("[ERR] yamux: Failed to read stream data: %v", err)
		s.recvLock.Unlock()
		return err
	}

	// Decrement the receive window
	s.recvWindow -= uint32(copiedLength)
	s.recvLock.Unlock()

	// Unblock any readers
	asyncNotify(s.recvNotifyCh)
	return nil
}

// SetDeadline sets the read and write deadlines
func (s *Stream) SetDeadline(t time.Time) error {
	if err := s.SetReadDeadline(t); err != nil {
		return err
	}
	if err := s.SetWriteDeadline(t); err != nil {
		return err
	}
	return nil
}

// SetReadDeadline sets the deadline for blocked and future Read calls.
func (s *Stream) SetReadDeadline(t time.Time) error {
	s.readDeadline.Store(t)
	asyncNotify(s.recvNotifyCh)
	return nil
}

// SetWriteDeadline sets the deadline for blocked and future Write calls
func (s *Stream) SetWriteDeadline(t time.Time) error {
	s.writeDeadline.Store(t)
	asyncNotify(s.sendNotifyCh)
	return nil
}

// Shrink is used to compact the amount of buffers utilized
// This is useful when using Yamux in a connection pool to reduce
// the idle memory utilization.
func (s *Stream) Shrink() {
	s.recvLock.Lock()
	if s.recvBuf != nil && s.recvBuf.Len() == 0 {
		s.recvBuf = nil
	}
	s.recvLock.Unlock()
}
