package server

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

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
	webhookHandler(rr, httptest.NewRequest(http.MethodPost, "/validate-exec", strings.NewReader("{}")))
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
	webhookHandler(rr, httptest.NewRequest(http.MethodPost, "/validate-exec", strings.NewReader("{}")))
	if strings.Contains(rr.Body.String(), "too many concurrent") {
		t.Fatal("request rejected despite free capacity")
	}
	if rr.Code != http.StatusUnsupportedMediaType {
		t.Fatalf("status = %d, want request to reach execHandler (%d)", rr.Code, http.StatusUnsupportedMediaType)
	}
	if len(sem) != 0 {
		t.Fatalf("semaphore slot leaked: %d held", len(sem))
	}
}

func TestWebhookHandlerFailsClosedWithoutWriteDeadline(t *testing.T) {
	rr := httptest.NewRecorder()
	webhookHandler(rr, httptest.NewRequest(http.MethodPost, "/validate-exec", strings.NewReader("{}")))
	if rr.Code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want %d", rr.Code, http.StatusServiceUnavailable)
	}
	if len(webhookSemaphore()) != 0 {
		t.Fatal("semaphore slot held after deadline failure")
	}
}
