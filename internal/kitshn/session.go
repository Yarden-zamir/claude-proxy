package kitshn

import (
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"sync"
)

// Session binary frame channel IDs (packages/core/src/session.ts).
const (
	ChannelStdin     uint8 = 0
	ChannelStdout    uint8 = 1
	ChannelStderr    uint8 = 2
	ChannelExit      uint8 = 3
	ChannelResize    uint8 = 4
	ChannelCredit    uint8 = 5
	ChannelSignal    uint8 = 6
	ChannelDial      uint8 = 7
	ChannelKeepalive uint8 = 8
	ChannelClose     uint8 = 255

	FrameHeaderBytes   = 5
	InitialCreditBytes = 64 * 1024
)

var ErrInvalidFrame = errors.New("invalid kitshn session frame")

// SessionFrame is one decoded binary Session frame (`[channel u8][stream u32 BE][payload]`).
type SessionFrame struct {
	Channel uint8
	Stream  uint32
	Payload []byte
}

// EncodeFrame encodes one binary Session frame matching `@kitshn/core`'s `encodeFrame`.
func EncodeFrame(channel uint8, stream uint32, payload []byte) []byte {
	frame := make([]byte, FrameHeaderBytes+len(payload))
	frame[0] = channel
	binary.BigEndian.PutUint32(frame[1:5], stream)
	copy(frame[5:], payload)
	return frame
}

// DecodeFrame decodes a binary Session frame.
func DecodeFrame(raw []byte) (SessionFrame, error) {
	if len(raw) < FrameHeaderBytes {
		return SessionFrame{}, ErrInvalidFrame
	}
	payload := append([]byte(nil), raw[FrameHeaderBytes:]...)
	return SessionFrame{
		Channel: raw[0],
		Stream:  binary.BigEndian.Uint32(raw[1:5]),
		Payload: payload,
	}, nil
}

// EncodeExitFrame builds a stream `exit` frame (`code` nil when ended by a signal).
func EncodeExitFrame(stream uint32, code *int, signal *string, errText string) []byte {
	body := map[string]any{
		"code":   code,
		"signal": signal,
	}
	if errText != "" {
		if len(errText) > 4096 {
			errText = errText[:4096]
		}
		body["error"] = errText
	}
	payload, _ := json.Marshal(body)
	return EncodeFrame(ChannelExit, stream, payload)
}

// EncodeCreditFrame grants `bytes` of flow-control credit on `stream`.
func EncodeCreditFrame(stream uint32, bytes uint32) []byte {
	var payload [4]byte
	binary.BigEndian.PutUint32(payload[:], bytes)
	return EncodeFrame(ChannelCredit, stream, payload[:])
}

// EncodeKeepaliveFrame builds a stream-0 keepalive frame to keep WebSocket Sessions open across idle periods.
func EncodeKeepaliveFrame() []byte {
	return EncodeFrame(ChannelKeepalive, 0, nil)
}

// SessionHandle represents one live Session opened by the daemon (`session-open`) for a `session` op.
type SessionHandle struct {
	ID       int
	Op       string
	CardID   *string
	Caller   Caller
	Input    json.RawMessage
	client   *Client
	incoming chan SessionFrame
	done     chan struct{}
	once     sync.Once
}

func (s *SessionHandle) Incoming() <-chan SessionFrame { return s.incoming }
func (s *SessionHandle) Done() <-chan struct{}         { return s.done }

func (s *SessionHandle) markClosed() {
	s.once.Do(func() { close(s.done) })
}

// SendFrame sends one already-encoded binary Session frame to the daemon.
func (s *SessionHandle) SendFrame(ctx context.Context, raw []byte) error {
	select {
	case <-s.done:
		return ErrDisconnected
	default:
	}
	return s.client.writeMessage(ctx, map[string]any{
		"type":    "session-frame",
		"session": s.ID,
		"frame":   base64.StdEncoding.EncodeToString(raw),
	})
}

// SendStdout writes bytes to stream 0 stdout.
func (s *SessionHandle) SendStdout(ctx context.Context, data []byte) error {
	return s.SendFrame(ctx, EncodeFrame(ChannelStdout, 0, data))
}

// SendStderr writes bytes to stream 0 stderr.
func (s *SessionHandle) SendStderr(ctx context.Context, data []byte) error {
	return s.SendFrame(ctx, EncodeFrame(ChannelStderr, 0, data))
}

// SendExit sends the stream 0 exit frame.
func (s *SessionHandle) SendExit(ctx context.Context, code int, errText string) error {
	return s.SendFrame(ctx, EncodeExitFrame(0, &code, nil, errText))
}

// SendCredit grants additional stdin flow-control credit on stream 0.
func (s *SessionHandle) SendCredit(ctx context.Context, bytes uint32) error {
	return s.SendFrame(ctx, EncodeCreditFrame(0, bytes))
}

// SendKeepalive sends a keepalive frame on stream 0.
func (s *SessionHandle) SendKeepalive(ctx context.Context) error {
	return s.SendFrame(ctx, EncodeKeepaliveFrame())
}

// Close ends the Session and informs the daemon (`session-close` with `error: null` or non-empty text).
func (s *SessionHandle) Close(ctx context.Context, errText string) error {
	var closedNow bool
	s.once.Do(func() {
		closedNow = true
		close(s.done)
	})
	s.client.removeSession(s.ID, s)
	if !closedNow {
		return nil
	}
	var errField any
	if errText != "" {
		if len(errText) > 4096 {
			errText = errText[:4096]
		}
		errField = errText
	}
	return s.client.writeMessage(ctx, map[string]any{
		"type":    "session-close",
		"session": s.ID,
		"error":   errField,
	})
}
