#!/bin/sh
# The gate's mutation testing is split into CI jobs by file, as test/ci/gate-mutation.txt lists them:
# each job has to end within CI's time limit, and every file has to be in one.
#
#   gate-mutation.sh check     every non-test file of internal/gate in exactly one job, and each file a
#                              job names there
#   gate-mutation.sh matrix    the jobs as a GitHub Actions matrix: each job's name and the EXCLUDE
#                              that leaves gremlins its files alone
#   gate-mutation.sh exclude J the EXCLUDE of job J, to run it as CI does (make mutation EXCLUDE=…)
set -eu

cd "$(dirname "$0")/../.."
jobs=test/ci/gate-mutation.txt

# Each non-test file of the gate, by its name without .go
files() {
	for f in internal/gate/*.go; do
		case $f in *_test.go) continue ;; esac
		f=${f#internal/gate/}
		echo "${f%.go}"
	done
}

# Each job's line, without comments and blank lines: "name: file file ..."
lines() {
	sed -e 's/#.*//' -e '/^[[:space:]]*$/d' "$jobs"
}

check() {
	failed=0
	listed=$(lines | sed 's/^[^:]*://' | tr -s '[:space:]' '\n' | sed '/^$/d')

	for f in $(files); do
		n=$(printf '%s\n' "$listed" | grep -cx "$f" || true)
		if [ "$n" -ne 1 ]; then
			echo "gate-mutation: internal/gate/$f.go is in $n jobs of $jobs, not 1" >&2
			failed=1
		fi
	done

	for f in $listed; do
		if [ ! -f "internal/gate/$f.go" ]; then
			echo "gate-mutation: $jobs names $f, and internal/gate/$f.go doesn't exist" >&2
			failed=1
		fi
	done

	return "$failed"
}

matrix() {
	all=$(files)
	printf '['
	sep=
	lines | while IFS=: read -r name mine; do
		mine=" $(printf '%s' "$mine" | tr -s '[:space:]' ' ') "
		name=$(printf '%s' "$name" | tr -d '[:space:]')
		others=
		for f in $all; do
			case $mine in *" $f "*) ;; *) others="$others${others:+|}$f" ;; esac
		done
		# The regex's backslash, doubled for JSON
		printf '%s{"files":"%s","exclude":"(^|/)(%s)(_[^/]*)?\\\\.go$"}' "$sep" "$name" "$others"
		sep=,
	done
	printf ']\n'
}

# The EXCLUDE of one job, as matrix has it but with one backslash
exclude() {
	found=$(matrix | tr '{' '\n' | grep "\"files\":\"$1\"" | sed -e 's/.*"exclude":"//' -e 's/"}.*//' -e 's/\\\\/\\/' || true)
	if [ -z "$found" ]; then
		echo "gate-mutation: no job $1 in $jobs" >&2
		return 1
	fi

	echo "$found"
}

case ${1:-} in
check) check ;;
matrix) check && matrix ;;
exclude)
	[ -n "${2:-}" ] || { echo "usage: $0 exclude JOB" >&2; exit 2; }
	check && exclude "$2"
	;;
*)
	echo "usage: $0 check|matrix|exclude JOB" >&2
	exit 2
	;;
esac
