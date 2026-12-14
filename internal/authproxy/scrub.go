package authproxy

import (
	"bytes"
	"cmp"
	"errors"
	"io"
	"mime"
	"strings"
)

// ErrResponseTooLarge is returned when an upstream response body exceeds max_response_bytes.
var ErrResponseTooLarge = errors.New("upstream response exceeded max_response_bytes")

var redactedReplacement = []byte("[REDACTED]")

// shouldScrub reports whether a response with the given HTTP status and Content-Type
// should have the active credential scrubbed from its body.
// All 4xx/5xx responses are scrubbed regardless of Content-Type.
func shouldScrub(statusCode int, contentType string) bool {
	if statusCode >= 400 {
		return true
	}
	if strings.TrimSpace(contentType) == "" {
		return true
	}
	mediaType, _, err := mime.ParseMediaType(contentType)
	if err != nil {
		return true
	}
	mediaType = strings.ToLower(mediaType)
	if strings.HasPrefix(mediaType, "text/") {
		return true
	}
	switch mediaType {
	case "application/json",
		"application/xml",
		"application/javascript",
		"application/ecmascript",
		"application/x-www-form-urlencoded",
		"application/graphql",
		"application/problem+json",
		"application/problem+xml":
		return true
	}
	return strings.HasSuffix(mediaType, "+json") || strings.HasSuffix(mediaType, "+xml")
}

// limitedReadCloser enforces a strict byte ceiling on an upstream response body.
type limitedReadCloser struct {
	rc        io.ReadCloser
	remaining int64
	exceeded  bool
}

func newLimitedReadCloser(rc io.ReadCloser, maxBytes int64) io.ReadCloser {
	if maxBytes <= 0 {
		return rc
	}
	return &limitedReadCloser{
		rc:        rc,
		remaining: maxBytes,
	}
}

func (l *limitedReadCloser) Read(p []byte) (int, error) {
	if l.exceeded {
		return 0, ErrResponseTooLarge
	}
	if len(p) == 0 {
		return 0, nil
	}
	if l.remaining == 0 {
		var probe [1]byte
		n, err := l.rc.Read(probe[:])
		if n > 0 {
			l.exceeded = true
			return 0, ErrResponseTooLarge
		}
		if err != nil {
			return 0, err
		}
		return 0, nil
	}
	toRead := p
	if int64(len(toRead)) > l.remaining {
		toRead = p[:l.remaining]
	}
	n, err := l.rc.Read(toRead)
	l.remaining -= int64(n)
	return n, err
}

func (l *limitedReadCloser) Close() error {
	return l.rc.Close()
}

// scrubbingReadCloser performs streaming replacement of token bytes with [REDACTED]
// without double-buffering the full response body. At most len(token)-1 trailing
// bytes that match a prefix of token are held across chunk boundaries, allowing
// non-matching SSE/text frames to flush immediately.
type scrubbingReadCloser struct {
	rc          io.ReadCloser
	token       []byte
	replacement []byte
	hold        []byte
	pending     []byte
	work        []byte
	readBuf     []byte
	eof         bool
	readErr     error
}

func newScrubbingReadCloser(rc io.ReadCloser, token []byte) io.ReadCloser {
	if len(token) == 0 {
		return rc
	}
	return &scrubbingReadCloser{
		rc:          rc,
		token:       bytes.Clone(token),
		replacement: redactedReplacement,
		readBuf:     make([]byte, 4096),
	}
}

func (s *scrubbingReadCloser) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}

	for len(s.pending) == 0 {
		if s.eof {
			return 0, cmp.Or(s.readErr, io.EOF)
		}

		n, err := s.rc.Read(s.readBuf)
		if n > 0 {
			s.work = append(s.work[:0], s.hold...)
			s.work = append(s.work, s.readBuf[:n]...)
			s.hold = s.hold[:0]

			rem := s.work
			for {
				idx := bytes.Index(rem, s.token)
				if idx < 0 {
					break
				}
				s.pending = append(s.pending, rem[:idx]...)
				s.pending = append(s.pending, s.replacement...)
				rem = rem[idx+len(s.token):]
			}

			if err != nil {
				s.pending = append(s.pending, rem...)
				s.eof = true
				s.readErr = err
			} else {
				keep := longestPrefixSuffix(rem, s.token)
				emitLen := len(rem) - keep
				if emitLen > 0 {
					s.pending = append(s.pending, rem[:emitLen]...)
				}
				if keep > 0 {
					s.hold = append(s.hold[:0], rem[emitLen:]...)
				}
			}
		} else if err != nil {
			if len(s.hold) > 0 {
				s.pending = append(s.pending, s.hold...)
				s.hold = s.hold[:0]
			}
			s.eof = true
			s.readErr = err
		}
	}

	copied := copy(p, s.pending)
	if copied == len(s.pending) {
		s.pending = s.pending[:0]
	} else {
		s.pending = s.pending[copied:]
	}
	return copied, nil
}

func (s *scrubbingReadCloser) Close() error {
	clear(s.token)
	clear(s.hold)
	clear(s.work)
	clear(s.readBuf)
	return s.rc.Close()
}

// longestPrefixSuffix returns the length k (0 <= k < len(token)) of the longest
// suffix of data that is a proper prefix of token.
func longestPrefixSuffix(data, token []byte) int {
	maxK := min(len(data), len(token)-1)
	for k := maxK; k > 0; k-- {
		if bytes.HasPrefix(token, data[len(data)-k:]) {
			return k
		}
	}
	return 0
}
