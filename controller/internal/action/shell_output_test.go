package action

import (
	"bytes"
	"context"
	"io"
	"os"
	"os/exec"
	"runtime"
	"testing"
	"time"

	"github.com/littlewolf9527/xsight/controller/internal/store"
)

func TestCappedBufferWrites(t *testing.T) {
	out := NewCappedBuffer(5)
	if _, ok := any(out).(io.ReaderFrom); ok {
		t.Fatal("ReadFrom could bypass the write limit")
	}
	for i, p := range []string{"ab", "cdef", "gh", ""} {
		n, err := out.Write([]byte(p))
		if n != len(p) || err != nil || out.Truncated != (i > 0) {
			t.Fatalf("write %d: n=%d err=%v truncated=%t", i, n, err, out.Truncated)
		}
	}
	if string(out.Bytes()) != "abcde" || cap(out.Bytes()) != 5 {
		t.Fatal("did not retain exactly the bounded prefix")
	}
}

func TestExecuteShellOutputLimitWiring(t *testing.T) {
	fn := dao11aFunction(t, "shell.go", "executeShell")
	want := []string{
		"outBuf := NewCappedBuffer(shellOutputLimit)",
		"cmd.Stdout = outBuf",
		"cmd.Stderr = outBuf",
		"err = cmd.Run()",
	}
	for _, stmt := range fn.Body.List {
		if dao14c2Source(stmt) == want[0] {
			want = want[1:]
			if len(want) == 0 {
				return
			}
		}
	}
	t.Fatalf("missing shell output wiring: %s", want[0])
}

func TestShellOutputLimit(t *testing.T) {
	const childMode = "XSIGHT_TEST_SHELL_STREAM"
	const total = 50 << 20
	const chunk = 32 << 10
	if mode := os.Getenv(childMode); mode != "" {
		stdout := bytes.Repeat([]byte("o"), chunk)
		stderr := bytes.Repeat([]byte("e"), chunk)
		for i := 0; i < total/chunk; i++ {
			dest, data := os.Stdout, stdout
			if mode == "Stderr" || mode == "Mixed" && i%2 == 1 {
				dest, data = os.Stderr, stderr
			}
			if n, err := dest.Write(data); n != chunk || err != nil {
				os.Exit(7)
			}
		}
		os.Exit(0)
	}
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{"Stdout", "Stderr", "Mixed"} {
		t.Run(mode, func(t *testing.T) {
			t.Setenv(childMode, mode)
			const arg = "-test.run=^TestShellOutputLimit$"
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, executable, arg)
			out := NewCappedBuffer(shellOutputLimit)
			cmd.Stdout, cmd.Stderr = out, out
			if err := cmd.Run(); err != nil || cmd.ProcessState.ExitCode() != 0 {
				t.Fatalf("stream failed: %v", err)
			}
			want := bytes.Repeat([]byte("o"), 64<<10)
			if mode == "Stderr" {
				want = bytes.Repeat([]byte("e"), 64<<10)
			} else if mode == "Mixed" {
				copy(want[chunk:], bytes.Repeat([]byte("e"), chunk))
			}
			if !out.Truncated || !bytes.Equal(out.Bytes(), want) || cap(out.Bytes()) != len(want) {
				t.Fatalf("retained=%d capacity=%d truncated=%t", len(out.Bytes()), cap(out.Bytes()), out.Truncated)
			}

			conn := store.ShellConnector{ID: 7, Enabled: true, Command: executable, DefaultArgs: arg}
			s := dao9aShellStore{repo: dao9aShellRepo{connector: conn}}
			act := store.ResponseAction{ShellConnectorID: &conn.ID}
			// The final log is short even when the command accumulated its entire output.
			var before, after runtime.MemStats
			runtime.ReadMemStats(&before)
			row, err := executeShell(ctx, s, act, &store.Attack{}, "confirmed", "", "test", "on_detected", 1, nil)
			runtime.ReadMemStats(&after)
			if err != nil || row == nil || row.Status != "success" || row.StatusCode == nil || *row.StatusCode != 0 || row.ErrorMessage != "" {
				t.Fatalf("unexpected shell result: err=%v", err)
			}
			if row.ResponseBody != string(want[:1024]) {
				t.Fatalf("wrong log prefix, bytes=%d", len(row.ResponseBody))
			}
			allocated := after.TotalAlloc - before.TotalAlloc
			if allocated >= total {
				t.Errorf("controller allocated at least the entire command output: %d bytes", allocated)
			}
			t.Logf("sent=%d retained=%d logged=%d exit=%d allocated=%d", total, len(out.Bytes()), len(row.ResponseBody), *row.StatusCode, allocated)
		})
	}
}
