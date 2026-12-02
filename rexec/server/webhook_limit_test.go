package server

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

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

	rr := httptest.NewRecorder()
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

	drain()

	// The recorder has no read deadline support, so the handler still 503s,
	// but it must get past the semaphore and release its slot afterwards.
	rr = httptest.NewRecorder()
	webhookHandler(rr, httptest.NewRequest(http.MethodPost, "/validate-exec", strings.NewReader("{}")))
	if strings.Contains(rr.Body.String(), "too many concurrent") {
		t.Fatal("request rejected despite free capacity")
	}
	if len(sem) != 0 {
		t.Fatalf("semaphore slot leaked: %d held", len(sem))
	}
}
