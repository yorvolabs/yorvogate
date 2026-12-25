package gate

import (
	"fmt"
	"go/ast"
	"go/parser"
	gotoken "go/token"
	"maps"
	"net/http"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
)

// httpStatuses are net/http's statuses by the names the source gives them.
var httpStatuses = map[string]int{
	"StatusBadRequest": http.StatusBadRequest, "StatusUnauthorized": http.StatusUnauthorized, "StatusForbidden": http.StatusForbidden,
	"StatusNotFound": http.StatusNotFound, "StatusConflict": http.StatusConflict, "StatusRequestEntityTooLarge": http.StatusRequestEntityTooLarge,
	"StatusTooManyRequests": http.StatusTooManyRequests, "StatusInternalServerError": http.StatusInternalServerError,
	"StatusBadGateway": http.StatusBadGateway, "StatusServiceUnavailable": http.StatusServiceUnavailable,
	"StatusUnsupportedMediaType": http.StatusUnsupportedMediaType, "StatusRequestHeaderFieldsTooLarge": http.StatusRequestHeaderFieldsTooLarge,
	"StatusRequestTimeout": http.StatusRequestTimeout, "StatusMethodNotAllowed": http.StatusMethodNotAllowed,
}

// makers build a refusal from what they're given: their callers are read, not they.
var makers = []string{"refuse", "authFailed", "withCode", "refusal", "refusedFields", "refusedFieldsAs"}

// sourceStatuses are the statuses each code is answered with, read from every call in the package's source
// that builds a refusal. A call it can't read is an error: nothing is answered that it doesn't know of.
var sourceStatuses = sync.OnceValues(func() (map[Code][]int, error) {
	// The codes by the names their constants have
	names := map[string]Code{}
	found := map[Code]map[int]bool{}

	var (
		files    []*ast.File
		unread   []string
		problems []Code // a problem's, answered with the status of the refusal of all of them
		together = map[int]bool{}
		bounds   []Code           // a boundError's
		bounded  = map[int]bool{} // what those are answered with
	)

	set := gotoken.NewFileSet()

	entries, err := os.ReadDir(".")
	if err != nil {
		return nil, err
	}

	for _, e := range entries {
		if !strings.HasSuffix(e.Name(), ".go") || strings.HasSuffix(e.Name(), "_test.go") {
			continue
		}

		f, err := parser.ParseFile(set, e.Name(), nil, 0)
		if err != nil {
			return nil, err
		}

		files = append(files, f)

		ast.Inspect(f, func(n ast.Node) bool {
			if v, ok := n.(*ast.ValueSpec); ok && len(v.Names) == 1 && len(v.Values) == 1 {
				if t, ok := v.Type.(*ast.Ident); ok && t.Name == "Code" {
					text, _ := strconv.Unquote(v.Values[0].(*ast.BasicLit).Value)
					names[v.Names[0].Name] = Code(text)
				}
			}

			return true
		})
	}

	give := func(code Code, status int) {
		if found[code] == nil {
			found[code] = map[int]bool{}
		}

		found[code][status] = true
	}

	for _, f := range files {
		for _, d := range f.Decls {
			if fn, ok := d.(*ast.FuncDecl); ok && (slices.Contains(makers, fn.Name.Name) || fn.Name.Name == "add" && set.Position(fn.Pos()).Filename == "reasons.go") {
				continue
			}

			ast.Inspect(d, func(n ast.Node) bool {
				where := func() string { return set.Position(n.Pos()).String() }

				if lit, ok := n.(*ast.CompositeLit); ok {
					switch t, _ := lit.Type.(*ast.Ident); {
					case t == nil:
					case t.Name == "refusal", t.Name == "problem":
						unread = append(unread, where()+": a "+t.Name+" built by hand")
					case t.Name == "boundError":
						if id, ok := lit.Elts[0].(*ast.Ident); ok && names[id.Name] != "" {
							bounds = append(bounds, names[id.Name])
						} else {
							unread = append(unread, where()+": a boundError's code")
						}
					}

					return true
				}

				call, ok := n.(*ast.CallExpr)
				if !ok {
					return true
				}

				name := ""

				switch fun := call.Fun.(type) {
				case *ast.Ident:
					name = fun.Name
				case *ast.SelectorExpr:
					// (the metrics count what authFailed refuses, by another function of that name)
					if name = fun.Sel.Name; name == "authFailed" {
						return true
					}
				}

				code := func(e ast.Expr) (Code, bool) {
					if c, ok := e.(*ast.CallExpr); ok {
						if id, ok := c.Fun.(*ast.Ident); ok && id.Name == "codeOf" {
							e = c.Args[1]
						}
					}

					id, ok := e.(*ast.Ident)
					if !ok {
						return "", false
					}

					return names[id.Name], names[id.Name] != ""
				}

				// A problem added to the others, by whatever name add goes there
				if name == "add" && len(call.Args) >= 4 {
					if c, ok := code(call.Args[0]); ok {
						problems = append(problems, c)
					} else {
						unread = append(unread, where()+": a problem's code")
					}

					return true
				}

				if !slices.Contains(makers, name) || len(call.Args) < 2 {
					return true
				}

				status := 0
				if s, ok := call.Args[0].(*ast.SelectorExpr); ok {
					status = httpStatuses[s.Sel.Name]
				}

				if status == 0 {
					unread = append(unread, where()+": "+name+"'s status")

					return true
				}

				switch name {
				case "authFailed":
					give(CodeAuthRejected, status)
				case "refusedFields":
					give(CodeFieldNotAllowed, status)
				case "refusal":
					together[status] = true
				default:
					if s, ok := call.Args[1].(*ast.SelectorExpr); ok && s.Sel.Name == "code" && fmt.Sprint(s.X) == "bound" {
						bounded[status] = true
					} else if c, ok := code(call.Args[1]); ok {
						give(c, status)
					} else {
						unread = append(unread, where()+": "+name+"'s code")
					}
				}

				return true
			})
		}
	}

	for _, c := range problems {
		for status := range together {
			give(c, status)
		}
	}

	for _, c := range bounds {
		for status := range bounded {
			give(c, status)
		}
	}

	if len(unread) > 0 {
		return nil, fmt.Errorf("refusals the collector can't read: %s", strings.Join(unread, "; "))
	}

	out := map[Code][]int{}
	for c, statuses := range found {
		out[c] = slices.Sorted(maps.Keys(statuses))
	}

	return out, nil
})

// checkStatus holds a refusal answered to what the source was read to answer.
func checkStatus(r *refusal) []string {
	known, err := sourceStatuses()
	if err != nil {
		return nil // TestThe10ReasonCodesStay says so
	}

	if !slices.Contains(known[r.code], r.status) {
		return []string{fmt.Sprintf("%s answered with %d, and the source was read to answer it with %v", r.code, r.status, known[r.code])}
	}

	return nil
}

// Every code 1.0 has is a code still, answered with the same statuses; and every code there is is in a
// frozen file, 1.0's or a later release's, or said not to be.
func TestThe10ReasonCodesStay(t *testing.T) {
	now, err := sourceStatuses()
	if err != nil {
		t.Fatal(err)
	}

	if os.Getenv("YORVOGATE_PRINT_CONTRACT") == "1" {
		for _, c := range slices.Sorted(maps.Keys(now)) {
			fmt.Printf("%s %s\n", c, joined(now[c]))
		}

		return
	}

	frozen := map[Code]bool{}

	for _, row := range everyRelease(t, "codes.txt") {
		code := Code(row[0])
		frozen[code] = true

		if _, ok := Codes[code]; !ok {
			t.Errorf("%s: a frozen code that's gone", code)

			continue
		}

		if len(row) != 2 || joined(now[code]) != row[1] {
			t.Errorf("%s: answered with %s, frozen as %v", code, joined(now[code]), row[1:])
		}
	}

	for code := range Codes {
		if !frozen[code] && !unfrozen(t, "code "+string(code)) {
			t.Errorf("%s: in no codes.txt of test/contract, nor in unfrozen.txt", code)
		}
	}
}

func joined(statuses []int) string {
	texts := make([]string, len(statuses))
	for i, s := range statuses {
		texts[i] = strconv.Itoa(s)
	}

	return strings.Join(texts, ",")
}
