package gate

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"iter"
	"strings"
)

// Docker's lists have what every scope makes, and a scope chooses how large its objects' labels are.
// So a list is read one entry at a time, with no bound on the whole: a bound there would let one
// scope's objects fail another's request.

// maxEntry bounds one entry of a list of containers, networks or volumes, as read from Docker (usually
// 1–2 KiB). It's more than a scope can make one: its image (at most maxImage) and what a create's body
// gives it, as Docker escapes it.
var maxEntry int64 = 32 << 20

// listHead is how much of a filtered list is ready before its answer starts: a fault within it is
// answered as an error, and a list no longer than it has its length said.
const listHead = 32 << 10

// listReader reads a list of Docker's as it comes.
type listReader struct {
	entryScanner
	// What it lists, for an error
	kind string
	// How many entries over the bound were read past (when skip is set: an error otherwise)
	left int
}

// oversized is what becomes of an entry over a list's bound.
type oversized bool

const (
	// The list can't be read: what decides on it, or shows it, would miss an object
	failsList oversized = false
	// It's left out: only for a list nothing is decided by (the image list)
	leftOut oversized = true
)

// newListReader reads a list whose entries are at most bound bytes. A large one is held with the slot
// (large) that's the reader's for as long as ctx.
func newListReader(ctx context.Context, r io.Reader, kind string, bound int64, over oversized, large *largeSlot) *listReader {
	return &listReader{entryScanner: entryScanner{
		r: r, bound: bound, skip: over == leftOut, chunk: make([]byte, 32<<10),
		take: func() (func(), error) { return large.take(ctx) },
	}, kind: kind}
}

func (l *listReader) notAList(err error) error {
	if err == io.EOF {
		err = io.ErrUnexpectedEOF
	}

	// The slot's: nothing is wrong with the list
	var refused *refusal
	if errors.As(err, &refused) {
		return err
	}

	return fmt.Errorf("the %s list isn't a JSON list: %w", l.kind, err)
}

func (l *listReader) tooLarge() error {
	return answerTooLarge("an entry of Docker's %s list is over %d bytes", l.kind, l.bound)
}

// list gives each entry of a list in turn, which is each's only until it returns, and which each
// decodes: only where it ends is known here. It's true for a list that's null.
func (l *listReader) list(each func(json.RawMessage) error) (bool, error) {
	defer l.drop()

	c, err := l.token()
	if err != nil {
		return false, l.notAList(err)
	}

	if c != '[' {
		l.back()

		raw, _, err := l.value()
		if string(raw) == "null" {
			return true, nil
		}

		if err == nil {
			err = errors.New("it's another value")
		}

		return false, l.notAList(err)
	}

	for first := true; ; first = false {
		c, err := l.token()
		if err != nil {
			return false, l.notAList(err)
		}

		if c == ']' {
			return false, nil
		}

		switch {
		case first:
			l.back()
		case c != ',':
			return false, l.notAList(fmt.Errorf("%q between its entries", c))
		}

		raw, whole, err := l.value()
		if err != nil {
			return false, l.notAList(err)
		}

		if !whole {
			if !l.skip {
				return false, l.tooLarge()
			}

			l.left++

			continue
		}

		if err := each(raw); err != nil {
			return false, err
		}

		l.drop()
	}
}

// volumes reads a volume list's answer, an object whose Volumes are the list: at that field it calls
// list, which reads it, and for any other it calls other with its value.
func (l *listReader) volumes(list func(name string) error, other func(name string, value json.RawMessage) error) error {
	defer l.drop()

	c, err := l.token()
	if err != nil || c != '{' {
		return l.notAList(cmp.Or(err, errors.New("it isn't in an object")))
	}

	for first := true; ; first = false {
		c, err := l.token()
		if err != nil {
			return l.notAList(err)
		}

		if c == '}' {
			return nil
		}

		if !first {
			if c != ',' {
				return l.notAList(fmt.Errorf("%q between its fields", c))
			}

			if c, err = l.token(); err != nil {
				return l.notAList(err)
			}
		}

		if c != '"' {
			return l.notAList(fmt.Errorf("%q isn't a field", c))
		}

		l.back()

		raw, whole, err := l.value()
		if err != nil {
			return l.notAList(err)
		}

		if !whole {
			return l.tooLarge()
		}

		var name string
		if err := json.Unmarshal(raw, &name); err != nil {
			return l.notAList(err)
		}

		if c, err = l.token(); err != nil || c != ':' {
			return l.notAList(cmp.Or(err, errors.New("a field without a value")))
		}

		// As Go reads a field's name, whatever its case
		if strings.EqualFold(name, "Volumes") {
			if err := list(name); err != nil {
				return err
			}

			continue
		}

		switch raw, whole, err = l.value(); {
		case err != nil:
			return l.notAList(err)
		case !whole:
			return l.tooLarge()
		case !json.Valid(raw):
			return l.notAList(errors.New("a field's value isn't JSON"))
		}

		if err := other(name, raw); err != nil {
			return err
		}

		l.drop()
	}
}

// entryScanner finds where a JSON value ends, without decoding it: by its depth, and whether it's in a
// string. So it holds a value once, and one over the bound not at all. What it gives is checked by who
// decodes it, and is theirs only until the next is read.
type entryScanner struct {
	r io.Reader
	// The most bytes of a value that are kept, and whether one over it is read past, to its end
	bound int64
	skip  bool
	chunk []byte
	// What's read of r and not scanned yet
	ready []byte
	at    int
	kept  []byte
	// Takes the slot a large value is held with, and gives it back (nil when it isn't held)
	take func() (func(), error)
	give func()
}

// drop lets go of the value last read, and of the slot when it was held with it.
func (s *entryScanner) drop() {
	if s.kept = s.kept[:0]; cap(s.kept) > largeEntry {
		s.kept = nil
	}

	if s.give != nil {
		s.give()
		s.give = nil
	}
}

func (s *entryScanner) next() (byte, error) {
	for empty := 0; s.at == len(s.ready); empty++ {
		if empty == 100 {
			return 0, io.ErrNoProgress
		}

		n, err := s.r.Read(s.chunk)
		s.ready, s.at = s.chunk[:n], 0

		if n == 0 && err != nil {
			return 0, err
		}
	}

	s.at++

	return s.ready[s.at-1], nil
}

// back has the last byte read again.
func (s *entryScanner) back() { s.at-- }

func space(c byte) bool { return c == ' ' || c == '\t' || c == '\n' || c == '\r' }

// token is the next byte that isn't white space.
func (s *entryScanner) token() (byte, error) {
	for {
		c, err := s.next()
		if err != nil || !space(c) {
			return c, err
		}
	}
}

// value reads one value to its end. It's whole when it's within the bound; over it, nothing is kept.
func (s *entryScanner) value() (raw []byte, whole bool, err error) {
	s.drop()

	var (
		size                int64
		depth               int
		quoted, escaped, in bool
	)

	for {
		c, err := s.next()
		if err != nil {
			// A number or a word ends with the answer
			if err == io.EOF && in && depth == 0 && !quoted {
				return s.kept, size <= s.bound, io.EOF
			}

			return nil, false, err
		}

		if !in && space(c) {
			continue
		}

		// A number's or a word's end is what follows it
		if depth == 0 && !quoted && (space(c) && in || c == ',' || c == ']' || c == '}') {
			s.back()

			return s.kept, size <= s.bound, nil
		}

		in = true

		if size++; size <= s.bound {
			if size > largeEntry && s.give == nil {
				if s.give, err = s.take(); err != nil {
					return nil, false, err
				}
			}

			s.kept = append(s.kept, c)
		} else if size == s.bound+1 {
			if s.drop(); !s.skip {
				return nil, false, nil
			}
		}

		switch {
		case escaped:
			escaped = false
		case quoted:
			escaped = c == '\\'
			quoted = c != '"'
		case c == '"':
			quoted = true
		case c == '{' || c == '[':
			depth++
		case c == '}' || c == ']':
			depth--
		}

		if depth == 0 && !quoted && (c == '"' || c == '}' || c == ']') {
			return s.kept, size <= s.bound, nil
		}
	}
}

// filter writes what keep returns of each entry (nil leaves it out), each as it's read. A list that's
// null stays null.
func (l *listReader) filter(w io.Writer, keep func(json.RawMessage) (json.RawMessage, error)) error {
	before := "["

	null, err := l.list(func(raw json.RawMessage) error {
		kept, err := keep(raw)
		if err != nil || kept == nil {
			return err
		}

		if _, err := io.WriteString(w, before); err != nil {
			return err
		}

		before = ","
		_, err = w.Write(kept)

		return err
	})

	switch {
	case err != nil:
		return err
	case null:
		_, err = io.WriteString(w, "null")
	case before == "[":
		_, err = io.WriteString(w, "[]")
	default:
		_, err = io.WriteString(w, "]")
	}

	return err
}

// listFilter writes what a client gets of a list of Docker's, as it reads it.
type listFilter func(ctx context.Context, docker io.Reader, client io.Writer) error

// filteredList is a list's answer as the client reads it: what a listFilter writes, which runs only as
// far as it's read. So an answer its client doesn't read holds one entry, not the list. A fault is the
// reader's error, never its end.
type filteredList struct {
	docker io.Closer
	next   func() (error, bool)
	stop   func()
	// What's read and not passed on yet: the head, then the filter's last piece
	head, ready []byte
	err         error
}

// errListClosed stops a filter whose answer was closed.
var errListClosed = errors.New("the list's answer was closed")

type writerFunc func([]byte) (int, error)

func (f writerFunc) Write(p []byte) (int, error) { return f(p) }

func newFilteredList(ctx context.Context, docker io.ReadCloser, filter listFilter) *filteredList {
	f := &filteredList{docker: docker}

	f.next, f.stop = iter.Pull(func(yield func(error) bool) {
		err := filter(ctx, docker, writerFunc(func(p []byte) (int, error) {
			// Set here, so that nothing but ready holds it
			if f.ready = p; !yield(nil) {
				return 0, errListClosed
			}

			return len(p), nil
		}))
		if err != nil && !errors.Is(err, errListClosed) {
			yield(err)
		}
	})

	return f
}

// more has the filter write its next piece, once the last one is read.
func (f *filteredList) more() {
	// The filter drops it now, so it isn't held here either
	f.ready = nil

	err, ok := f.next()

	switch {
	case !ok:
		f.err = io.EOF
	case err != nil:
		// Wrapped: a fault that's an io.EOF isn't the list's end
		f.err = fmt.Errorf("reading Docker's list: %w", err)
	}
}

// begin reads the list's head, and returns its length when that's all of it, or -1. A fault in it is
// returned: nothing has gone to the client yet.
func (f *filteredList) begin() (int, error) {
	for f.err == nil && len(f.head) < listHead {
		// Copied, since the next piece takes its place; but not the last, which may be a large entry
		f.head = append(f.head, f.ready...)

		if f.more(); len(f.head)+len(f.ready) >= listHead {
			break
		}
	}

	switch {
	case f.err == io.EOF:
		return len(f.head), nil
	case f.err != nil:
		return 0, f.err
	}

	return -1, nil
}

func (f *filteredList) Read(p []byte) (int, error) {
	n := 0

	// As many pieces as fit, so a list of small entries isn't written one by one
	for n < len(p) {
		if len(f.head) > 0 {
			c := copy(p[n:], f.head)
			n, f.head = n+c, f.head[c:]

			continue
		}

		if len(f.ready) == 0 {
			if f.err != nil {
				break
			}

			f.more()

			continue
		}

		c := copy(p[n:], f.ready)
		n, f.ready = n+c, f.ready[c:]
	}

	if n == 0 && len(p) > 0 {
		return 0, f.err
	}

	return n, nil
}

func (f *filteredList) Close() error {
	f.stop()
	f.head, f.ready, f.err = nil, nil, errListClosed

	return f.docker.Close()
}
