package gate

import (
	"errors"
	"fmt"
	"strings"
)

// Code is a refusal's reason code: stable, the part of a refusal a program reads (its message is for
// people, and may change). Every refusal has one, from this list only (a test holds every refusal
// site to it, and the configuration docs' table to this list).
type Code string

// The codes. auth.rejected is the only code of an authentication failure, whatever its cause, so a
// client learns nothing of which scopes exist (its cause is logged, as auth_failure).
const (
	CodeAuthRejected Code = "auth.rejected"
	CodeUndecided    Code = "gate.undecided"

	CodeUnknownEndpoint Code = "route.unknown-endpoint"
	CodeInvalidRoute    Code = "route.invalid"
	CodeListenerDenies  Code = "listener.not-allowed"
	CodeScopeDenies     Code = "scope.endpoint-not-allowed"

	CodeNotFound     Code = "scope.not-found"
	CodeNameNotOwn   Code = "scope.name-not-own"
	CodeNameTaken    Code = "scope.name-taken"
	CodeLabelNotOwn  Code = "scope.label-not-own"
	CodeImageNotOwn  Code = "scope.image-not-own"
	CodeObjectNotOwn Code = "scope.object-not-own"
	// One of its own containers has what the scope may not have
	CodeContainerHostAccess Code = "scope.container-host-access"

	CodeBodyMissing     Code = "body.missing"
	CodeBodyUnexpected  Code = "body.unexpected"
	CodeBodyInvalid     Code = "body.invalid"
	CodeBodyTooLarge    Code = "body.too-large"
	CodeBodyUnreadable  Code = "body.unreadable"
	CodeBodyStalled     Code = "body.stalled"
	CodeFieldNotAllowed Code = "body.field-not-allowed"

	CodeHeaderTwice       Code = "header.twice"
	CodeHeaderTooLong     Code = "header.too-long"
	CodeHeaderContentType Code = "header.content-type"
	CodeFormBody          Code = "header.form-body"

	CodeQueryNotAllowed Code = "query.not-allowed"
	CodeQueryTwice      Code = "query.twice"
	CodeQueryInvalid    Code = "query.invalid"
	CodeUpgradeOnly     Code = "stream.upgrade-only"

	CodeHostAccess Code = "policy.host-access"
	CodeNamespace  Code = "policy.namespace"
	CodeCapability Code = "policy.capability"
	CodeSecurity   Code = "policy.security"
	CodeRuntime    Code = "policy.runtime"
	CodeLogging    Code = "policy.logging"
	CodeLimit      Code = "policy.limit"
	CodeMount      Code = "policy.mount"
	CodeNetwork    Code = "policy.network"
	CodeEgress     Code = "policy.egress"
	CodeBuilder    Code = "policy.builder"
	CodeExec       Code = "policy.exec"
	CodeRegistry   Code = "policy.registry"
	CodePlatform   Code = "policy.platform"
	CodeImage      Code = "policy.image"

	CodeApprovalPending Code = "approval.pending"
	CodeApprovalDenied  Code = "approval.denied"
	CodeApprovalTooMany Code = "approval.too-many"

	CodeScopeRequests        Code = "scope.too-many-requests"
	CodeScopeLargeEntry      Code = "scope.large-entry"
	CodeScopeConnections     Code = "scope.too-many-connections"
	CodeScopeConnectionBound Code = "scope.connection-bound"
	CodeScopeExpired         Code = "scope.expired"

	CodeLoadTooLarge   Code = "load.too-large"
	CodeLoadSpoolFull  Code = "load.spool-full"
	CodeLoadBusy       Code = "load.busy"
	CodeLoadUnpacked   Code = "load.unpacked"
	CodeLoadEntries    Code = "load.entries"
	CodeLoadStalled    Code = "load.stalled"
	CodeLoadUnreadable Code = "load.unreadable"
	CodeLoadInvalid    Code = "load.invalid"

	CodeDefaultsUnread    Code = "daemon.defaults-unread"
	CodeDefaultsUnsafe    Code = "daemon.defaults-unsafe"
	CodeDaemonUnknown     Code = "daemon.unavailable"
	CodeDockerUnreachable Code = "daemon.unreachable"
	CodeAnswerTooLarge    Code = "daemon.answer-too-large"
	CodeVersionNotServed  Code = "daemon.version-not-served"
)

// Codes are the codes and what each means: the configuration docs' table (docs/configuration.md#reason-codes).
var Codes = map[Code]string{
	CodeAuthRejected: "No such scope, or not its credentials (token, certificate, socket or peer user). Every authentication failure has this code; its cause is only logged.",
	CodeUndecided:    "YorvoGate couldn't decide on the request (an error of its own, or Docker's while it looked something up).",

	CodeUnknownEndpoint: "An endpoint YorvoGate doesn't know (a newer Docker's, or none of Docker's).",
	CodeInvalidRoute:    "The path isn't canonical, or its API version isn't one YorvoGate serves.",
	CodeListenerDenies:  "The endpoint isn't one of the trusted listener's groups.",
	CodeScopeDenies:     "The endpoint isn't one a scope may use.",

	CodeNotFound:            "The object isn't the scope's: answered as one that doesn't exist.",
	CodeNameNotOwn:          "The name isn't under the scope's prefixes.",
	CodeNameTaken:           "The name is under the scope's prefixes, but another owner's object has it.",
	CodeLabelNotOwn:         "The object doesn't carry the scope's owner label, or carries another scope's.",
	CodeImageNotOwn:         "The image name isn't in the scope's image namespaces.",
	CodeObjectNotOwn:        "What the request joins, mounts or prunes (a container, network or volume) isn't the scope's.",
	CodeContainerHostAccess: "It runs code in, reads, writes or joins one of the scope's containers that has what the scope may not have (the host's namespaces, devices or paths, more capabilities). Recreate it through YorvoGate.",

	CodeBodyMissing:     "The endpoint takes a body, and none came.",
	CodeBodyUnexpected:  "The endpoint takes no body, and one came.",
	CodeBodyInvalid:     "The body isn't one value of what Docker reads there.",
	CodeBodyTooLarge:    "The body is larger than body_limit, or over 4 MiB where it creates a container, a network or a volume.",
	CodeBodyUnreadable:  "The body couldn't be read (it stopped, or came too slowly).",
	CodeBodyStalled:     "A body forwarded as it comes (an archive put into a container) stopped arriving.",
	CodeFieldNotAllowed: "A field of the body is set that a scope may not set.",

	CodeHeaderTwice:       "A header YorvoGate reads or forwards is given more than once.",
	CodeHeaderTooLong:     "A header is longer than YorvoGate forwards.",
	CodeHeaderContentType: "The Content-Type isn't one value, or isn't valid.",
	CodeFormBody:          "A form body, whose parameters Docker would read over the checked query.",

	CodeQueryNotAllowed: "A query parameter that isn't allowed, or that YorvoGate doesn't forward, for the endpoint.",
	CodeQueryTwice:      "A query parameter is given more than once.",
	CodeQueryInvalid:    "A query parameter's value isn't valid (filters that aren't JSON lists, or one YorvoGate doesn't list).",
	CodeUpgradeOnly:     "A stream allowed only as an HTTP upgrade, to the protocol Docker switches to.",

	CodeHostAccess: "It would reach the host: privileged, a host path, devices, published ports.",
	CodeNamespace:  "A namespace mode that isn't allowed (the host's, or one Docker would read as the host's).",
	CodeCapability: "A capability beyond the listener's, or not dropping all where it must.",
	CodeSecurity:   "A security option, or no-new-privileges, that isn't the listener's.",
	CodeRuntime:    "A runtime or isolation that isn't allowed.",
	CodeLogging:    "A log driver or log option that isn't allowed.",
	CodeLimit:      "A resource limit missing, above the listener's, or one that's unlimited.",
	CodeMount:      "A mount or volume that isn't allowed (its type, source, driver, options or subpath).",
	CodeNetwork:    "A network, alias, address, driver or subnet that isn't allowed.",
	CodeEgress:     "A network that isn't internal, for a scope without egress.",
	CodeBuilder:    "A builder that isn't configured as a builder must be, or a use of it beyond buildctl dial-stdio.",
	CodeExec:       "An exec that isn't allowed (privileged).",
	CodeRegistry:   "A registry the listener's scopes may not pull from.",
	CodePlatform:   "A platform that isn't the host's, nor one the listener allows.",
	CodeImage:      "An image reference that isn't valid, or missing.",

	CodeApprovalPending: "The request needs a person's approval (it keeps within what the listener's approvable allows): it's asked, by the approval's id. Once it's approved, send the same request again; it runs once.",
	CodeApprovalDenied:  "A person denied the request (the approval's id): the same request is denied until the ask expires.",
	CodeApprovalTooMany: "The scope has as many asks waiting as the listener allows (approvals.pending), or the gate as many as it keeps: retry when one is answered (Retry-After).",

	CodeScopeLargeEntry:      "Another of the scope's requests has held over 64 KiB of what Docker answered (a list's entry; a network's or an image's inspection, an image's history) for 30 s, and a scope holds one such piece at once: read that answer to its end, or close it (Retry-After). Or 20 s went by while others of its requests were decided on with objects described in over 64 KiB, one at once: try again. When a list's answer has already started, its connection is cut instead.",
	CodeScopeRequests:        "The scope has as many requests in flight as the listener allows (limits.requests): retry when one ends (Retry-After).",
	CodeScopeConnections:     "The scope has as many connections open as the listener allows (limits.connections): use one of them. The connection is closed.",
	CodeScopeExpired:         "The scope has expired (its file's expires): every request of it is refused until the file gives a later time, or is removed.",
	CodeScopeConnectionBound: "The connection is another scope's: a connection is the scope of its first request. The connection is closed.",

	CodeLoadTooLarge:   "The image archive is larger than load_limit, or than the spool (spool.limit).",
	CodeLoadSpoolFull:  "The image spool is full now: retry (Retry-After).",
	CodeLoadBusy:       "Too many image loads at once: retry (Retry-After).",
	CodeLoadUnpacked:   "The archive decompresses to more than its bound (spool.ratio, spool.unpacked), or took too long to check.",
	CodeLoadEntries:    "The archive has more entries than an image archive may.",
	CodeLoadStalled:    "The archive stopped arriving, or arrives too slowly.",
	CodeLoadUnreadable: "The archive couldn't be read.",
	CodeLoadInvalid:    "The archive isn't an image archive YorvoGate reads, or holds names or blobs it may not.",

	CodeDefaultsUnread:    "Docker's defaults haven't been read yet: scoped requests wait for them.",
	CodeDefaultsUnsafe:    "Docker's defaults would widen what scopes may do (or couldn't be read).",
	CodeDaemonUnknown:     "Something of Docker's own that a check needs couldn't be read (its platform).",
	CodeDockerUnreachable: "Docker didn't answer a request YorvoGate forwarded.",
	CodeAnswerTooLarge:    "Docker's answer is larger than YorvoGate passes on (a container, network or volume of a list over 32 MiB, an image it has to check over 1 MiB, another answer over 16 MiB). When a list's answer has already started, its connection is cut instead.",
	CodeVersionNotServed:  "The request's API version is one YorvoGate serves, but Docker on this host doesn't (newer or older than its range).",
}

// problem is one of the reasons a request is refused: its code, where it is, what's allowed there,
// and what's wrong.
type problem struct {
	code    Code
	at      where
	allowed *Allowed
	text    string
}

// adder adds a problem to those of a request (a check's that collects several).
type adder = func(code Code, at where, allowed *Allowed, format string, args ...any)

// problems collects a request's problems.
type problems []problem

func (p *problems) add(code Code, at where, allowed *Allowed, format string, args ...any) {
	*p = append(*p, problem{code: code, at: at, allowed: allowed, text: problemText(format, args...)})
}

// problemText is what a refusal says, bounded where it enters: without a login, and safe to show.
func problemText(format string, args ...any) string {
	return Shown(withoutLogin(fmt.Sprintf(format, args...)), maxText)
}

// refusal is the one refusal of every problem: the first's code, and the first maxProblems of them
// (the message too says only those, and how many more there are).
func (p problems) refusal(status int, prefix string) *refusal {
	shown := p[:min(len(p), maxProblems)]

	texts := make([]string, len(shown))
	for i, pr := range shown {
		texts[i] = pr.text
	}

	reason := prefix + ": " + strings.Join(texts, "; ")
	if more := len(p) - len(shown); more > 0 {
		reason += fmt.Sprintf("; and %d more", more)
	}

	return &refusal{status: status, code: p[0].code, reason: Shown(reason, maxReason), problems: shown, total: len(p)}
}

// refusedFields is the refusal of fields a scope may not set: each a problem, at its path (under
// base) in the body.
func refusedFields(status int, prefix, base string, fields []string) *refusal {
	return refusedFieldsAs(status, CodeFieldNotAllowed, prefix, base, fields)
}

// refusedFieldsAs is refusedFields with another code (a builder's).
func refusedFieldsAs(status int, code Code, prefix, base string, fields []string) *refusal {
	var found problems
	for _, f := range fields {
		found.add(code, at(inBody, base+f), allowUnset(), "%s isn't allowed", base+f)
	}

	return found.refusal(status, prefix)
}

// codeOf is an error's code, when it's a refusal, or else the one given.
func codeOf(err error, otherwise Code) Code {
	var r *refusal
	if errors.As(err, &r) {
		return r.code
	}

	return otherwise
}
