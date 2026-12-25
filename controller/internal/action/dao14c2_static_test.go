package action

import (
	"bytes"
	"fmt"
	"go/ast"
	"go/format"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func dao14c2Parse(t *testing.T, path string, src any) *ast.File {
	t.Helper()
	f, err := parser.ParseFile(token.NewFileSet(), path, src, 0)
	if err != nil {
		t.Fatal(err)
	}
	return f
}
func dao14c2Function(f *ast.File, name string) *ast.FuncDecl {
	for _, d := range f.Decls {
		if fn, ok := d.(*ast.FuncDecl); ok && fn.Name.Name == name {
			return fn
		}
	}
	return nil
}
func actionFunctionSource(t *testing.T, name string) (string, *ast.FuncDecl) {
	t.Helper()
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	var path string
	var found *ast.FuncDecl
	for _, file := range files {
		if strings.HasSuffix(file, "_test.go") {
			continue
		}
		if fn := dao14c2Function(dao14c2Parse(t, file, nil), name); fn != nil {
			if found != nil {
				t.Fatalf("ambiguous action function %s in %s and %s", name, path, file)
			}
			path, found = file, fn
		}
	}
	if found == nil {
		t.Fatalf("missing action function %s", name)
	}
	return path, found
}

func actionFunction(t *testing.T, name string) *ast.FuncDecl {
	t.Helper()
	_, fn := actionFunctionSource(t, name)
	return fn
}

func dao14c2Ident(n ast.Node, name string) bool {
	id, ok := n.(*ast.Ident)
	return ok && id.Name == name
}
func dao14c2Create(call *ast.CallExpr) bool {
	s, ok := call.Fun.(*ast.SelectorExpr)
	if !ok || s.Sel.Name != "Create" {
		return false
	}
	r, ok := s.X.(*ast.CallExpr)
	if !ok {
		return false
	}
	m, ok := r.Fun.(*ast.SelectorExpr)
	return ok && m.Sel.Name == "ActionExecLog"
}
func dao14c2Counts(n ast.Node) (creates, writes int) {
	ast.Inspect(n, func(n ast.Node) bool {
		if call, ok := n.(*ast.CallExpr); ok {
			if dao14c2Create(call) {
				creates++
			}
			if dao14c2Ident(call.Fun, "writeExecLog") {
				writes++
			}
		}
		return true
	})
	return
}
func dao14c2Source(n ast.Node) string {
	var b bytes.Buffer
	_ = format.Node(&b, token.NewFileSet(), n)
	return b.String()
}

func dao14c2DispatchCounts(t *testing.T, fn *ast.FuncDecl) (creates, writes int) {
	t.Helper()
	seen := map[string]bool{}
	for _, stmt := range fn.Body.List {
		sw, ok := stmt.(*ast.SwitchStmt)
		if !ok || dao14c2Source(sw.Tag) != "act.ActionType" {
			continue
		}
		for _, branch := range sw.Body.List {
			clause := branch.(*ast.CaseClause)
			if len(clause.Body) != 1 {
				t.Fatalf("expected one direct dispatch in %s", dao14c2Source(clause))
			}
			stmt, ok := clause.Body[0].(*ast.ExprStmt)
			if !ok {
				t.Fatal("expected a dispatch call")
			}
			call, ok := stmt.X.(*ast.CallExpr)
			if !ok {
				t.Fatal("expected a direct call")
			}
			sel, ok := call.Fun.(*ast.SelectorExpr)
			if !ok || !dao14c2Ident(sel.X, "e") || seen[sel.Sel.Name] {
				t.Fatalf("expected a distinct engine method in %s", dao14c2Source(clause))
			}
			seen[sel.Sel.Name] = true
			handler := actionFunction(t, sel.Sel.Name)
			c, w := dao14c2Counts(handler.Body)
			creates += c
			writes += w
		}
	}
	dao14c2Assert(t, "ActionHandlers", len(seen) == 6, seen)
	return creates, writes
}

func TestDao14c2_S1(t *testing.T) {
	for _, tc := range []struct {
		fn    string
		count int
	}{{"executeAction", 9}, {"executeRecoveredBGPWithdraw", 1}, {"executeRecoveredBGPWithdrawByAnnouncement", 1}, {"bgpDelayedWithdrawWorker", 1}} {
		t.Run(tc.fn, func(t *testing.T) {
			fn := actionFunction(t, tc.fn)
			creates, writes := dao14c2Counts(fn.Body)
			if tc.fn == "executeAction" {
				c, w := dao14c2DispatchCounts(t, fn)
				creates += c
				writes += w
			}
			t.Logf("SCANNER %s Create=%d writeExecLog=%d", tc.fn, creates, writes)
			dao14c2Assert(t, "NoDirectCreate", creates == 0, creates)
			dao14c2Assert(t, "WriteCount", writes == tc.count, writes)
		})
	}
}
func TestDao14c2_S1b(t *testing.T) {
	fn := dao14c2Function(dao14c2Parse(t, "bgp.go", nil), "bgpAnnounce")
	count, bad := 0, 0
	ast.Inspect(fn.Body, func(n ast.Node) bool {
		if c, ok := n.(*ast.CallExpr); ok && dao14c2Ident(c.Fun, "writeSkipLog") {
			count++
			if len(c.Args) == 0 || dao14c2Ident(c.Args[0], "ctx") {
				bad++
			}
		}
		return true
	})
	dao14c2Assert(t, "OverrideContext", count == 1 && bad == 0, fmt.Sprintf("calls=%d action-ctx=%d", count, bad))
}
func TestDao14c2_S1c(t *testing.T) {
	ctx := actionFunction(t, "execLogContext")
	write := actionFunction(t, "writeExecLog")
	ctxOK := false
	if ctx != nil && len(ctx.Body.List) == 1 {
		ret, ok := ctx.Body.List[0].(*ast.ReturnStmt)
		ctxOK = ok && len(ret.Results) == 1 && dao14c2Source(ret.Results[0]) == "context.WithTimeout(context.Background(), dbOperationTimeout)"
	}
	dao14c2Assert(t, "FreshBackgroundBudget", ctxOK, ctx != nil)
	writeOK := false
	if write != nil && len(write.Body.List) == 3 {
		assign, aOK := write.Body.List[0].(*ast.AssignStmt)
		deferCall, dOK := write.Body.List[1].(*ast.DeferStmt)
		ret, rOK := write.Body.List[2].(*ast.ReturnStmt)
		writeOK = aOK && dOK && rOK && dao14c2Source(assign) == "ctx, cancel := execLogContext()" && dao14c2Source(deferCall.Call) == "cancel()" && len(ret.Results) == 1 && dao14c2Source(ret.Results[0]) == "s.ActionExecLog().Create(ctx, l)"
	}
	dao14c2Assert(t, "SynchronousWriteAndCancel", writeOK, write != nil)
}
func TestDao14c2_S2(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]int{
		"writeSkipLog":                 1,
		"writeExecLog":                 1,
		"ForceRemove":                  1,
		"CloseSyntheticXDropRuleLocal": 1,
		"createRules":                  3,
	}
	total := 0
	for _, file := range files {
		if strings.HasSuffix(file, "_test.go") {
			continue
		}
		tree := dao14c2Parse(t, file, nil)
		n, _ := dao14c2Counts(tree)
		total += n
		for _, d := range tree.Decls {
			fn, ok := d.(*ast.FuncDecl)
			if !ok || fn.Body == nil {
				continue
			}
			name := fn.Name.Name
			creates, _ := dao14c2Counts(fn.Body)
			if creates != 0 || want[name] != 0 {
				dao14c2Assert(t, name+".Inventory", creates == want[name], fmt.Sprintf("Create=%d want=%d", creates, want[name]))
				delete(want, name)
			}
		}
	}
	dao14c2Assert(t, "CompleteInventory", len(want) == 0 && total == 7, fmt.Sprintf("total=%d missing=%v", total, want))
	// r2: all unified withdrawal log paths use the independently budgeted
	// writeExecLog helper. S1c continues to freeze that helper's context contract.
	for _, name := range []string{"xdropLog", "scheduleXDrop"} {
		fn := actionFunction(t, name)
		creates, writes := dao14c2Counts(fn.Body)
		dao14c2Assert(t, name+".IndependentLog", creates == 0 && writes == 1,
			fmt.Sprintf("Create=%d writeExecLog=%d", creates, writes))
	}
}

type dao14c2DispatchScan struct{ calls, methodValues, invalid int }

func dao14c2ScanDispatch(f *ast.File, inStartFile bool) (out dao14c2DispatchScan) {
	var stack []ast.Node
	ast.Inspect(f, func(n ast.Node) bool {
		if n == nil {
			stack = stack[:len(stack)-1]
			return false
		}
		if sel, ok := n.(*ast.SelectorExpr); ok && sel.Sel.Name == "HandleEvent" {
			parent := stack[len(stack)-1]
			call, isCall := parent.(*ast.CallExpr)
			if !isCall || call.Fun != sel {
				out.methodValues++
			} else {
				out.calls++
				_, expr := stack[len(stack)-2].(*ast.ExprStmt)
				inStart, inFor, inGo := false, false, false
				for _, ancestor := range stack {
					switch a := ancestor.(type) {
					case *ast.FuncDecl:
						inStart = a.Name.Name == "Start"
					case *ast.ForStmt:
						inFor = true
					case *ast.GoStmt:
						inGo = true
					}
				}
				if !expr || !inStart || !inFor || !inGo || !inStartFile {
					out.invalid++
				}
			}
		}
		stack = append(stack, n)
		return true
	})
	return
}
func TestDao14c2_S3(t *testing.T) {
	startFile, start := actionFunctionSource(t, "Start")
	if start.Recv == nil || dao14c2Source(start.Recv.List[0].Type) != "*Engine" {
		t.Fatal("missing Engine.Start")
	}
	total := dao14c2DispatchScan{}
	err := filepath.WalkDir("../..", func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		r := dao14c2ScanDispatch(dao14c2Parse(t, path, nil), path == filepath.Join("../../internal/action", startFile))
		total.calls += r.calls
		total.methodValues += r.methodValues
		total.invalid += r.invalid
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	dao14c2Assert(t, "SerialCall", total.calls == 1 && total.invalid == 0, total)
	dao14c2Assert(t, "NoMethodValues", total.methodValues == 0, total)
	src, err := os.ReadFile(startFile)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ name, replacement string }{{"GoCall", "go e.HandleEvent(item.event)"}, {"MethodValue", "f := e.HandleEvent; f(item.event)"}} {
		mutated := strings.Replace(string(src), "e.HandleEvent(item.event)", tc.replacement, 1)
		if mutated == string(src) {
			t.Fatal("DEVICE dispatcher mutation did not apply")
		}
		r := dao14c2ScanDispatch(dao14c2Parse(t, startFile, mutated), true)
		dao14c2Assert(t, "SelfCheck."+tc.name, r.calls != 1 || r.invalid != 0 || r.methodValues != 0, r)
	}
}
