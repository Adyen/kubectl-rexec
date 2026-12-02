package server

import (
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

const validExecReview = `{"request":{"uid":"123","kind":{"kind":"PodExecOptions"}}}`

func jsonWebhookRequest(body string) *http.Request {
	req := httptest.NewRequest(http.MethodPost, "/validate-exec", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	return req
}

// stalledBody models a client that sent headers but never finishes the body.
type stalledBody struct {
	started chan struct{}
	once    sync.Once
	release chan struct{}
}

func newStalledBody(release chan struct{}) *stalledBody {
	return &stalledBody{started: make(chan struct{}), release: release}
}

func (b *stalledBody) Read([]byte) (int, error) {
	b.once.Do(func() { close(b.started) })
	<-b.release
	return 0, io.ErrUnexpectedEOF
}

// startStalledWebhookRequests launches n webhook requests that block mid-body,
// and returns once every one of them is reading.
func startStalledWebhookRequests(t *testing.T, n int) {
	t.Helper()
	release := make(chan struct{})
	var wg sync.WaitGroup
	t.Cleanup(func() {
		close(release)
		wg.Wait()
	})
	for i := 0; i < n; i++ {
		body := newStalledBody(release)
		req := httptest.NewRequest(http.MethodPost, "/validate-exec", body)
		req.Header.Set("Content-Type", "application/json")
		wg.Add(1)
		go func() {
			defer wg.Done()
			webhookHandler(newDeadlineRecorder(), req)
		}()
		select {
		case <-body.started:
		case <-time.After(5 * time.Second):
			t.Fatalf("stalled request %d never started reading its body", i)
		}
	}
}

func paddedExecReview(size int) string {
	return `{"request":{"uid":"` + strings.Repeat("a", size) + `","kind":{"kind":"PodExecOptions"}}}`
}

// Requests that never finish their body must not occupy the shared slots,
// otherwise any caller can make the fail-closed webhook reject every
// legitimate pods/exec admission review.
func TestWebhookStalledBodiesDoNotExhaustSharedSlots(t *testing.T) {
	sem := webhookSemaphore()
	startStalledWebhookRequests(t, 2*cap(sem))

	rr := newDeadlineRecorder()
	webhookHandler(rr, jsonWebhookRequest(validExecReview))
	if rr.Code != http.StatusOK {
		t.Fatalf("legitimate admission review: status = %d, body = %q", rr.Code, rr.Body.String())
	}
	if len(sem) != 0 {
		t.Fatalf("stalled body reads hold %d shared slots", len(sem))
	}
	if n := webhookBufferedBytes.Load(); n != 0 {
		t.Fatalf("stalled empty bodies hold %d buffered bytes of budget", n)
	}
}

func TestWebhookRejectsWhenBufferBudgetExhausted(t *testing.T) {
	old := MaxWebhookBufferedBytes
	t.Cleanup(func() { MaxWebhookBufferedBytes = old })
	MaxWebhookBufferedBytes = 2 * webhookBodyChunk

	rr := newDeadlineRecorder()
	webhookHandler(rr, jsonWebhookRequest(paddedExecReview(4*webhookBodyChunk)))
	if rr.Code != http.StatusServiceUnavailable || !strings.Contains(rr.Body.String(), "too many concurrent") {
		t.Fatalf("over budget: status = %d, body = %q", rr.Code, rr.Body.String())
	}
	if rr.Header().Get("Retry-After") == "" {
		t.Fatal("missing Retry-After header")
	}
	if n := webhookBufferedBytes.Load(); n != 0 {
		t.Fatalf("budget leaked after rejection: %d", n)
	}

	rr = newDeadlineRecorder()
	webhookHandler(rr, jsonWebhookRequest(paddedExecReview(webhookBodyChunk)))
	if rr.Code != http.StatusOK {
		t.Fatalf("within budget: status = %d, body = %q", rr.Code, rr.Body.String())
	}
	if !strings.Contains(rr.Body.String(), strings.Repeat("a", webhookBodyChunk)) {
		t.Fatal("multi-chunk body was not reassembled intact")
	}
}

func TestWebhookBufferBudgetReleased(t *testing.T) {
	bodies := []string{
		validExecReview,
		paddedExecReview(10 * webhookBodyChunk),
		"{not json" + strings.Repeat(" ", 3*webhookBodyChunk),
		paddedExecReview(maxAdmissionReviewBytes),
	}
	for i, body := range bodies {
		webhookHandler(newDeadlineRecorder(), jsonWebhookRequest(body))
		if n := webhookBufferedBytes.Load(); n != 0 {
			t.Fatalf("body %d: buffered byte budget leaked: %d", i, n)
		}
	}
}

func newDeadlineRecorder() *deadlineRecorder {
	return &deadlineRecorder{ResponseRecorder: httptest.NewRecorder()}
}

func TestWebhookHandlerRejectsWhenSaturated(t *testing.T) {
	sem := webhookSemaphore()
	for i := 0; i < cap(sem); i++ {
		sem <- struct{}{}
	}
	drained := false
	drain := func() {
		if drained {
			return
		}
		drained = true
		for i := 0; i < cap(sem); i++ {
			<-sem
		}
	}
	defer drain()

	rr := newDeadlineRecorder()
	webhookHandler(rr, jsonWebhookRequest("{}"))
	if rr.Code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want %d", rr.Code, http.StatusServiceUnavailable)
	}
	if !strings.Contains(rr.Body.String(), "too many concurrent") {
		t.Fatalf("unexpected body %q", rr.Body.String())
	}
	if rr.Header().Get("Retry-After") == "" {
		t.Fatal("missing Retry-After header")
	}
	if rr.deadline.IsZero() || rr.writeDeadline.IsZero() {
		t.Fatal("read and write deadlines must be set even when the request is rejected")
	}

	drain()

	rr = newDeadlineRecorder()
	webhookHandler(rr, jsonWebhookRequest("{}"))
	if strings.Contains(rr.Body.String(), "too many concurrent") {
		t.Fatal("request rejected despite free capacity")
	}
	// "{}" has no AdmissionReview.Request, so reaching admission yields 400.
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want request to reach admission (%d)", rr.Code, http.StatusBadRequest)
	}
	if len(sem) != 0 {
		t.Fatalf("semaphore slot leaked: %d held", len(sem))
	}
}

type noWriteDeadlineRecorder struct {
	*httptest.ResponseRecorder
	readDeadlineSet bool
}

func (w *noWriteDeadlineRecorder) SetReadDeadline(time.Time) error {
	w.readDeadlineSet = true
	return nil
}

func (w *noWriteDeadlineRecorder) SetWriteDeadline(time.Time) error {
	return errors.New("write deadline unsupported")
}

func TestWebhookHandlerFailsClosedWithoutWriteDeadline(t *testing.T) {
	rr := &noWriteDeadlineRecorder{ResponseRecorder: httptest.NewRecorder()}
	webhookHandler(rr, httptest.NewRequest(http.MethodPost, "/validate-exec", strings.NewReader("{}")))
	if !rr.readDeadlineSet {
		t.Fatal("read deadline was not attempted before the write deadline")
	}
	if rr.Code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want %d", rr.Code, http.StatusServiceUnavailable)
	}
	if !strings.Contains(rr.Body.String(), "write deadline unavailable") {
		t.Fatalf("unexpected body %q", rr.Body.String())
	}
	if len(webhookSemaphore()) != 0 {
		t.Fatal("semaphore slot held after deadline failure")
	}
}
