package gate

import (
	"context"
	"fmt"
	"strings"
)

// What only the tests ask of the gate's own types.

// text is what's allowed, as a message says it after "allowed: ".
func (a *Allowed) text() string {
	if a == nil {
		return ""
	}

	values := make([]string, len(a.Values))
	for i, v := range a.Values {
		values[i] = fmt.Sprint(v)
	}

	return strings.Join(values, ", ")
}

// all is what every scope holds together.
func (c *scopeCounts) all() int {
	c.mu.Lock()
	defer c.mu.Unlock()

	sum := 0
	for _, n := range c.n {
		sum += n
	}

	return sum
}

// acquire is acquireBy with nothing to give up on.
func (l *loadLimiter) acquire(scope string) func() {
	release, _ := l.acquireBy(context.Background(), nil, scope)

	return release
}

// loading is how many scopes have a load in flight or waiting.
func (l *loadLimiter) loading() int {
	l.mu.Lock()
	defer l.mu.Unlock()

	return len(l.sem)
}
