package api

import (
	"go/ast"
	"go/parser"
	"go/token"
	"testing"
)

func TestActionSetStatic(t *testing.T) {
	fs := token.NewFileSet()
	file, err := parser.ParseFile(fs, "responses.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	ast.Inspect(file, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		sel, ok := ast.Unparen(call.Fun).(*ast.SelectorExpr)
		if !ok {
			return true
		}
		switch sel.Sel.Name {
		case "CreateAction", "UpdateAction", "DeleteAction", "SetPairedWith":
			t.Errorf("%s: unexpected %s call", fs.Position(call.Pos()), sel.Sel.Name)
		case "Set":
			if receiver, ok := ast.Unparen(sel.X).(*ast.CallExpr); ok {
				if getter, ok := ast.Unparen(receiver.Fun).(*ast.SelectorExpr); ok && getter.Sel.Name == "XDropTargets" {
					t.Errorf("%s: unexpected XDropTargets().Set call", fs.Position(call.Pos()))
				}
			}
		}
		return true
	})
}
