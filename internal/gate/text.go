package gate

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"reflect"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Text a client chose leaves the gate one way, made safe to show (Shown): in the log, in a refusal, in
// what a person is asked, and in what the commands print. A terminal, or a log read as text, then shows
// what's there, on one line, and one request can't write megabytes of it.

const (
	// maxText bounds one value: a problem's text, an attribute of a log line.
	maxText = 1 << 10
	// maxReason bounds a refusal's whole reason, and a list in a log line.
	maxReason = 8 << 10
	// maxField bounds the place of a problem, which may hold a key of the client's.
	maxField = 512
)

// Shown is a text at most n bytes long that shows as what it is: a character that isn't seen, or that
// changes how others are (a control, a line break, a bidirectional override, a space other than " "),
// is written as its code. The length is that of the escaped text, "…" added where it was cut. A
// backslash is left alone, so shown twice it's the same.
func Shown(s string, n int) string {
	var b strings.Builder

	for i, r := range s {
		if b.Len() > n {
			break
		}

		switch {
		case r == utf8.RuneError && !strings.HasPrefix(s[i:], "\uFFFD"):
			fmt.Fprintf(&b, `\x%02x`, s[i])
		case r == '\t':
			b.WriteString(`\t`)
		case r == '\r':
			b.WriteString(`\r`)
		case r == '\n':
			b.WriteString(`\n`)
		case unicode.IsPrint(r) && !unseen(r):
			b.WriteRune(r)
		case r > 0xffff:
			fmt.Fprintf(&b, `\U%08x`, r)
		default:
			fmt.Fprintf(&b, `\u%04x`, r)
		}
	}

	out := b.String()
	if len(out) > n {
		for n > 0 && !utf8.RuneStart(out[n]) {
			n--
		}

		out = out[:n] + "…"
	}

	// None is left: said once more in the form code scanning knows
	return strings.ReplaceAll(strings.ReplaceAll(out, "\r", `\r`), "\n", `\n`)
}

// plain tells whether a name shows as it is, in one word, to a person asked: printable ASCII alone. A
// letter of another script may look like another, or reorder what's around it.
func plain(name string) bool {
	return len(name) <= maxField && withoutLogin(name) == name && !strings.ContainsFunc(name, func(r rune) bool { return r < 0x21 || r > 0x7e })
}

// unseen tells whether a character shows as nothing, though it's a letter, a mark or a symbol: a
// filler, a variation selector, the empty Braille pattern.
func unseen(r rune) bool {
	return r == '\u2800' || unicode.In(r, unicode.Other_Default_Ignorable_Code_Point, unicode.Variation_Selector)
}

// SafeLog is a log's handler with every value of every line made safe to show, however it was given:
// what's bounded where it enters (refuse, problems.add) is so already, and this holds for the rest.
func SafeLog(h slog.Handler) slog.Handler {
	return safeLog{h}
}

type safeLog struct{ slog.Handler }

func (h safeLog) Handle(ctx context.Context, r slog.Record) error {
	safe := slog.NewRecord(r.Time, r.Level, Shown(r.Message, maxText), r.PC)

	r.Attrs(func(a slog.Attr) bool {
		safe.AddAttrs(safeAttr(a))

		return true
	})

	return h.Handler.Handle(ctx, safe)
}

func (h safeLog) WithAttrs(attrs []slog.Attr) slog.Handler {
	safe := make([]slog.Attr, len(attrs))
	for i, a := range attrs {
		safe[i] = safeAttr(a)
	}

	return safeLog{h.Handler.WithAttrs(safe)}
}

func (h safeLog) WithGroup(name string) slog.Handler {
	return safeLog{h.Handler.WithGroup(name)}
}

func safeAttr(a slog.Attr) slog.Attr {
	v := a.Value.Resolve()

	switch v.Kind() {
	case slog.KindString:
		v = slog.StringValue(Shown(v.String(), maxText))
	case slog.KindGroup:
		var group []slog.Attr
		for _, x := range v.Group() {
			group = append(group, safeAttr(x))
		}

		v = slog.GroupValue(group...)
	case slog.KindAny:
		v = slog.AnyValue(safeValue(v.Any()))
	}

	return slog.Attr{Key: Shown(a.Key, maxField), Value: v}
}

// safeValue is a value of another type made safe: an error or a text as its text, a list of texts as
// its texts, and anything else as its JSON, when that's no longer than a text may be.
func safeValue(v any) any {
	if err, ok := v.(error); ok {
		return Shown(err.Error(), maxText)
	}

	of := reflect.ValueOf(v)

	switch {
	case of.Kind() == reflect.String:
		return Shown(of.String(), maxText)
	case of.Kind() == reflect.Slice && of.Type().Elem().Kind() == reflect.String:
		texts, size := make([]string, 0, min(of.Len(), 64)), 0

		for i := range of.Len() {
			text := Shown(of.Index(i).String(), maxText)
			if size += len(text); size > maxReason {
				return append(texts, fmt.Sprintf("… and %d more", of.Len()-i))
			}

			texts = append(texts, text)
		}

		return texts
	}

	encoded, err := json.Marshal(v)
	if err != nil {
		return Shown(fmt.Sprint(v), maxText)
	}

	if text := string(encoded); Shown(text, maxReason) != text {
		return Shown(text, maxReason)
	}

	return v
}
