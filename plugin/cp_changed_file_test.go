package plugin

import (
	"archive/tar"
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"k8s.io/client-go/tools/remotecommand"
	utilexec "k8s.io/client-go/util/exec"
)

func TestCopyFromPodTarExitCodes(t *testing.T) {
	const changed = "tar: app.log: file changed as we read it\n"
	for _, tc := range []struct {
		name, stderr string
		code         int
		wantCopy     bool
	}{
		{"file changed while read", changed, 1, true},
		{"fatal error", changed + "tar: Exiting with failure status due to previous errors\n", 2, false},
		{"other exit 1", "tar: short read\n", 1, false},
		{"another file shrank", "tar: b.log: File shrank by 512 bytes; padding with zeros\n" + changed, 1, false},
		{"message only in a file name", "tar: can't open 'file changed as we read it': Permission denied\n", 1, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			o := newFakeExecCopyOptions(func(_ context.Context, opts remotecommand.StreamOptions) error {
				tw := tar.NewWriter(opts.Stdout)
				_ = tw.WriteHeader(&tar.Header{Name: "app.log", Mode: 0o600, Size: 5, Typeflag: tar.TypeReg})
				_, _ = tw.Write([]byte("hello"))
				_ = tw.Close()
				_, _ = opts.Stderr.Write([]byte(tc.stderr))
				return utilexec.CodeExitError{Err: errors.New("exit"), Code: tc.code}
			})
			dest := filepath.Join(t.TempDir(), "app.log")
			err := runCopyWithin(t, o, context.Background(), dest, 5*time.Second)
			got, readErr := os.ReadFile(dest)
			if tc.wantCopy && (err != nil || string(got) != "hello") {
				t.Fatalf("copy = %v, file %q, want the file", err, got)
			}
			if !tc.wantCopy && (err == nil || readErr == nil) {
				t.Fatalf("copy = %v, file %q, want an error and no file", err, got)
			}
		})
	}
}
