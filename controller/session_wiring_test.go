package main

import (
	"go/ast"
	"go/parser"
	"go/token"
	"testing"
)

func TestSessions_G12_MainWiring(t *testing.T) {
	f, err := parser.ParseFile(token.NewFileSet(), "main.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	var server, revoker *ast.Object
	ast.Inspect(f, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok || len(call.Args) != 1 {
			return true
		}
		sel, ok := call.Fun.(*ast.SelectorExpr)
		if !ok {
			return true
		}
		pkg, ok := sel.X.(*ast.Ident)
		if !ok {
			return true
		}
		switch pkg.Name + "." + sel.Sel.Name {
		case "ingestion.NewServer":
			if id, ok := call.Args[0].(*ast.Ident); ok {
				server = id.Obj
			}
		case "api.NewRouter":
			deps, ok := call.Args[0].(*ast.CompositeLit)
			if !ok {
				return true
			}
			for _, elt := range deps.Elts {
				kv, ok := elt.(*ast.KeyValueExpr)
				if !ok {
					continue
				}
				key, ok := kv.Key.(*ast.Ident)
				if !ok || key.Name != "NodeSessions" {
					continue
				}
				if id, ok := kv.Value.(*ast.Ident); ok {
					revoker = id.Obj
				}
			}
		}
		return true
	})
	if server == nil || server != revoker {
		t.Fatal("API NodeSessions must reference the handler passed to ingestion.NewServer")
	}
}
