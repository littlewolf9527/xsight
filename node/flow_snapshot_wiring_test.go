package main

import (
	"go/ast"
	"testing"
)

func TestFlowSnapshotSaveWiring(t *testing.T) {
	fn := dao13fFunc(t, dao13fAST(t, "node/flow_main.go"), "runFlowMode")
	fields, saves := 0, 0
	ast.Inspect(fn.Body, func(n ast.Node) bool {
		switch v := n.(type) {
		case *ast.CompositeLit:
			if dao13fText(v.Type) == "config.Snapshot" {
				for _, field := range v.Elts {
					if kv, ok := field.(*ast.KeyValueExpr); ok && dao13fText(kv.Key) == "FlowListeners" && dao13fText(kv.Value) == "snapshotFlowListeners(newFlowCfg)" {
						fields++
					}
				}
			}
		case *ast.CallExpr:
			if dao13fText(v) == "config.SaveSnapshot(cfg.NodeID, snap)" {
				saves++
			}
		}
		return true
	})
	if fields != 1 || saves != 1 {
		t.Fatalf("snapshot listener assignments=%d saves=%d, want 1 each", fields, saves)
	}
}

func TestFlowSnapshotRestoreWiring(t *testing.T) {
	fn := dao13fFunc(t, dao13fAST(t, "node/flow_main.go"), "runFlowMode")
	restores, applies := 0, 0
	dao13fWalk(fn.Body, func(n ast.Node) {
		switch v := n.(type) {
		case *ast.AssignStmt:
			if dao13fText(v) == "pbListeners := restoreFlowListeners(snap.FlowListeners)" {
				restores++
			}
		case *ast.CallExpr:
			if dao13fText(v) == "applyFlowListeners(pbListeners, aggregator, &activeListeners)" {
				applies++
			}
		}
	})
	if restores != 1 || applies != 1 {
		t.Fatalf("snapshot restores=%d applies=%d, want 1 each", restores, applies)
	}
}
