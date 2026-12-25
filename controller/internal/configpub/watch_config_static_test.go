package configpub

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSingleFlowSourceConfigConstruction(t *testing.T) {
	fset := token.NewFileSet()
	var sites []token.Position
	for _, dir := range []string{".", "../ingestion"} {
		entries, err := os.ReadDir(dir)
		if err != nil {
			t.Fatal(err)
		}
		for _, entry := range entries {
			name := entry.Name()
			if entry.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
				continue
			}
			file, err := parser.ParseFile(fset, filepath.Join(dir, name), nil, parser.SkipObjectResolution)
			if err != nil {
				t.Fatal(err)
			}
			ast.Inspect(file, func(n ast.Node) bool {
				var typ ast.Expr
				switch x := n.(type) {
				case *ast.CompositeLit:
					typ = x.Type
				case *ast.CallExpr:
					if fn, ok := x.Fun.(*ast.Ident); ok && fn.Name == "new" && len(x.Args) == 1 {
						typ = x.Args[0]
					}
				}
				if sel, ok := typ.(*ast.SelectorExpr); ok && sel.Sel.Name == "FlowSourceConfig" {
					sites = append(sites, fset.Position(sel.Pos()))
				}
				return true
			})
		}
	}
	if len(sites) != 1 {
		t.Fatalf("want one pb.FlowSourceConfig construction, got %d at %v", len(sites), sites)
	}
	t.Logf("single pb.FlowSourceConfig construction at %v", sites[0])
}
