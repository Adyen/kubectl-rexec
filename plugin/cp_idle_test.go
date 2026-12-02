package plugin

import (
	"bytes"
	"context"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"
	restclient "k8s.io/client-go/rest"
	"k8s.io/client-go/tools/remotecommand"
	"k8s.io/kubectl/pkg/scheme"
)

type fakeExecutor func(ctx context.Context, opts remotecommand.StreamOptions) error

func (f fakeExecutor) Stream(opts remotecommand.StreamOptions) error {
	return f(context.Background(), opts)
}

func (f fakeExecutor) StreamWithContext(ctx context.Context, opts remotecommand.StreamOptions) error {
	return f(ctx, opts)
}

func newFakeExecCopyOptions(stream fakeExecutor) *CopyOptions {
	o := newDefaultCopyOptions()
	o.Clientset = fake.NewSimpleClientset(&corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: "my-pod", Namespace: "default"},
		Spec:       corev1.PodSpec{Containers: []corev1.Container{{Name: "app"}}},
	})
	o.ClientConfig = &restclient.Config{
		Host: "https://127.0.0.1:1",
		ContentConfig: restclient.ContentConfig{
			GroupVersion:         &corev1.SchemeGroupVersion,
			NegotiatedSerializer: scheme.Codecs,
		},
	}
	o.newExecutor = func(*restclient.Config, string, *url.URL) (remotecommand.Executor, error) {
		return stream, nil
	}
	return o
}

func runCopyWithin(t *testing.T, o *CopyOptions, ctx context.Context, dest string, limit time.Duration) error {
	t.Helper()
	src := &fileSpec{PodName: "my-pod", PodNamespace: "default", File: "/tmp/app.log"}
	errCh := make(chan error, 1)
	go func() { errCh <- o.copyFromPod(ctx, src, &fileSpec{File: dest}) }()
	select {
	case err := <-errCh:
		return err
	case <-time.After(limit):
		t.Fatalf("copy still blocked after %s", limit)
		return nil
	}
}

// A pod that keeps the exec stream open without sending data must not block
// the copy forever. The fake mirrors the SPDY executor: it returns ctx.Err()
// on cancellation while its stream goroutine may still be writing.
func TestCopyFromPodAbortsStalledTransfer(t *testing.T) {
	archive := createTestTar(t, map[string]string{"app.log": contentStr}).Bytes()
	lateWriterDone := make(chan struct{})
	o := newFakeExecCopyOptions(func(ctx context.Context, opts remotecommand.StreamOptions) error {
		if _, err := opts.Stdout.Write(archive[:100]); err != nil {
			return err
		}
		go func() {
			defer close(lateWriterDone)
			<-ctx.Done()
			for i := 0; i < 50; i++ {
				_, _ = opts.Stdout.Write([]byte("late"))
				_, _ = opts.Stderr.Write([]byte("late"))
			}
		}()
		<-ctx.Done()
		return ctx.Err()
	})
	o.IdleTimeout = 100 * time.Millisecond

	err := runCopyWithin(t, o, context.Background(), t.TempDir(), 5*time.Second)
	<-lateWriterDone
	if err == nil || !strings.Contains(err.Error(), "stalled") {
		t.Fatalf("err = %v, want a stalled-transfer error", err)
	}
}

// The limit is on inactivity, not total duration: a slow transfer that keeps
// sending data must complete even when it takes longer than the timeout.
func TestCopyFromPodSlowButActiveTransferSucceeds(t *testing.T) {
	archive := createTestTar(t, map[string]string{"app.log": contentStr}).Bytes()
	const chunks = 8
	o := newFakeExecCopyOptions(func(ctx context.Context, opts remotecommand.StreamOptions) error {
		size := (len(archive) + chunks - 1) / chunks
		for rest := archive; len(rest) > 0; {
			n := min(size, len(rest))
			if _, err := opts.Stdout.Write(rest[:n]); err != nil {
				return err
			}
			rest = rest[n:]
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(60 * time.Millisecond):
			}
		}
		return nil
	})
	o.IdleTimeout = 250 * time.Millisecond

	dest := filepath.Join(t.TempDir(), "app.log")
	start := time.Now()
	if err := runCopyWithin(t, o, context.Background(), dest, 5*time.Second); err != nil {
		t.Fatalf("copy failed: %v", err)
	}
	if elapsed := time.Since(start); elapsed < o.IdleTimeout {
		t.Fatalf("transfer took %s, test needs it to outlast the %s idle timeout", elapsed, o.IdleTimeout)
	}
	got, err := os.ReadFile(dest)
	if err != nil || !bytes.Equal(got, []byte(contentStr)) {
		t.Fatalf("copied content = %q, %v; want %q", got, err, contentStr)
	}
}

func TestCopyFromPodParentCancellationIsNotReportedAsStall(t *testing.T) {
	o := newFakeExecCopyOptions(func(ctx context.Context, _ remotecommand.StreamOptions) error {
		<-ctx.Done()
		return ctx.Err()
	})
	o.IdleTimeout = time.Hour

	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(50*time.Millisecond, cancel)
	err := runCopyWithin(t, o, ctx, t.TempDir(), 5*time.Second)
	if err == nil || strings.Contains(err.Error(), "stalled") || !strings.Contains(err.Error(), context.Canceled.Error()) {
		t.Fatalf("err = %v, want the parent cancellation", err)
	}
}

func TestIdleWatchRejectsWritesAfterStop(t *testing.T) {
	var buf bytes.Buffer
	_, w := newIdleWatch(context.Background(), time.Hour)
	tracked := w.track(&buf)
	if _, err := tracked.Write([]byte("ok")); err != nil {
		t.Fatal(err)
	}
	if w.stop() {
		t.Fatal("watch reported a stall without one")
	}
	if _, err := tracked.Write([]byte("late")); err == nil {
		t.Fatal("write after stop succeeded")
	}
	if buf.String() != "ok" {
		t.Fatalf("buffer = %q, want only pre-stop data", buf.String())
	}
}
