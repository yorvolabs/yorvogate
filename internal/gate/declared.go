package gate

// What each endpoint a scope may use does, declared in its row of forScopes: the rules read it there, and
// from no list of their own. The zero value of each field says nothing was declared, and an endpoint
// that leaves one is refused (undeclared), so one added without them reaches nothing.

// declared is what an endpoint does with a scope's objects.
type declared struct {
	// starts: a container is on its networks again after it (stillAllowed checks them)
	starts yesOrNo
	// runs: code runs in a container, or runs again (runsInside keeps an egress-free scope's inside)
	runs yesOrNo
	// reaches: it runs code in a container, reads or writes its files, or lists its processes, which a
	// scope does only in one that has nothing the scope may not have (reachable). One that only looks at
	// a container or ends it doesn't: a scope may see and remove any of its own.
	reaches yesOrNo
	// needs are the objects a request names, each where it names it, that its rule holds to the scope's
	// own, or to those it may use (none, when there's none). The objects in a list's filters are in
	// filterKeys.
	needs []need
	// answers is how Docker's answer goes to the scope
	answers handling
}

// yesOrNo is a question's answer; its zero value is none.
type yesOrNo int

const (
	no yesOrNo = iota + 1
	yes
)

// need is an object a request names: its kind, and where the request names it.
type need struct {
	kind string
	at   where
}

const (
	containerKind = "container"
	execKind      = "exec"
	networkKind   = "network"
	volumeKind    = "volume"
	imageKind     = "image"
)

// none: the request names no object.
var none = []need{}

func needs(all ...need) []need { return all }

// handling is how Docker's answer to an allowed request goes to the scope. It's about a 200: another
// success is refused where the answer is checked (nothing read it), and an error goes as Docker wrote
// it, everywhere, since its rule let the request through and it's about what the request named.
type handling struct {
	how answerKind
	// Why it may go as it is
	why string
}

type answerKind int

const (
	// isFiltered: the rule sets what checks it (scoped.answer, or answerStream)
	isFiltered answerKind = iota + 1
	// goesAsIs: as Docker wrote it
	goesAsIs
	// isStream: as it comes, for as long as it does
	isStream
)

// checks: field by field, or entry by entry.
var checks = handling{how: isFiltered}

func asIs(why string) handling     { return handling{how: goesAsIs, why: why} }
func streamed(why string) handling { return handling{how: isStream, why: why} }

// The ways an endpoint treats a container
var (
	starting = declared{starts: yes, runs: yes, reaches: yes}
	running  = declared{starts: no, runs: yes, reaches: yes}
	reaching = declared{starts: no, runs: no, reaches: yes}
	outside  = declared{starts: no, runs: no, reaches: no}
)

// of declares the rest of what an endpoint does.
func (d declared) of(answers handling, objects []need) declared {
	d.answers, d.needs = answers, objects

	return d
}

// undeclared is what an endpoint leaves unsaid, or "".
func (d declared) undeclared() string {
	switch {
	case d.starts == 0:
		return "whether it starts a container"
	case d.runs == 0:
		return "whether it runs code"
	case d.reaches == 0:
		return "whether it reaches into a container"
	case d.needs == nil:
		return "the objects it needs"
	case d.answers.how == 0:
		return "how its answer is handled"
	}

	return ""
}
