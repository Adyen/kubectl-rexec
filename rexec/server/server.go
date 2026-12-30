package server

import (
	"bytes"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/uuid"
	"github.com/gorilla/mux"
	admissionv1 "k8s.io/api/admission/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// maxAdmissionReviewBytes caps the /validate-exec request body. Real
// AdmissionReview payloads are a few KiB at most.
const maxAdmissionReviewBytes = 1 << 20 // 1 MiB

// MaxConcurrentWebhookRequests bounds /validate-exec requests that are
// decoding and answering a fully received body; excess requests are rejected
// with 503 instead of queueing.
var MaxConcurrentWebhookRequests = 64

// MaxWebhookBufferedBytes bounds the memory held by /validate-exec bodies
// being received. It is charged only for bytes a client has actually sent past
// the first chunk, so connections that stall mid-body cannot exhaust it cheaply.
var MaxWebhookBufferedBytes int64 = 64 << 20 // 64 MiB

const webhookBodyChunk = 4 << 10

var webhookBufferedBytes atomic.Int64

func reserveWebhookBytes(n int64) bool {
	if webhookBufferedBytes.Add(n) > MaxWebhookBufferedBytes {
		webhookBufferedBytes.Add(-n)
		return false
	}
	return true
}

// webhookIOTimeout bounds reading the request and writing the response on
// /validate-exec only; it does not apply to long-running exec sessions.
const webhookIOTimeout = 10 * time.Second

var (
	webhookSem     chan struct{}
	webhookSemOnce sync.Once
)

func webhookSemaphore() chan struct{} {
	webhookSemOnce.Do(func() {
		n := MaxConcurrentWebhookRequests
		if n < 1 {
			n = 64
		}
		webhookSem = make(chan struct{}, n)
	})
	return webhookSem
}

const maxRecordingSessions = 128
const maxRecordingSessionsPerUser = 16

type recordingSessionLimiter struct {
	mu      sync.Mutex
	total   int
	perUser map[string]int
}

var recordingSessions recordingSessionLimiter

func (l *recordingSessionLimiter) acquire(user string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.total >= maxRecordingSessions || l.perUser[user] >= maxRecordingSessionsPerUser {
		return false
	}
	if l.perUser == nil {
		l.perUser = make(map[string]int)
	}
	l.total++
	l.perUser[user]++
	return true
}

func (l *recordingSessionLimiter) release(user string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.total--
	l.perUser[user]--
	if l.perUser[user] == 0 {
		delete(l.perUser, user)
	}
}

type rexecRequest struct {
	namespace string
	pod       string
	user      string
}

type rexecExecParams struct {
	command        []string
	needsRecording bool
	container      string
	clientIP       string
	tty            bool
}

func Server() {
	// creating a mux router
	r := mux.NewRouter()

	// handling rexec request to handler
	r.HandleFunc("/apis/audit.adyen.internal/v1beta1/namespaces/{namespace}/pods/{pod}/exec", instrumentHandler("rexec", rexecHandler))
	// returning some dummy json making kubeapiserver happier
	r.HandleFunc("/apis/audit.adyen.internal/v1beta1", instrumentHandler("discovery", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		if _, err := w.Write([]byte(httpSpec)); err != nil {
			SysLogger.Error().Err(err).Msg("failed to write response")
		}
	}))
	// handle native pod exec through a validating webhook
	r.HandleFunc("/validate-exec", instrumentHandler("webhook", webhookHandler))

	// start tls listener.
	//
	// ClientCAs is the front-proxy (requestheader) CA published by the
	// kube-apiserver. VerifyClientCertIfGiven makes the handshake validate any
	// client certificate presented against it, so rexecHandler can require a
	// verified front-proxy identity before trusting impersonation headers. We do
	// not RequireAndVerifyClientCert at the listener because the admission
	// webhook (/validate-exec) is served on the same port and the apiserver does
	// not necessarily present a requestheader certificate when calling it.
	// ReadHeaderTimeout bounds slow headers. The webhook sets its own body
	// read deadline without imposing one on long-running exec sessions.
	srv := &http.Server{
		Addr:              ":8443",
		Handler:           r,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       120 * time.Second,
		TLSConfig: &tls.Config{
			MinVersion: tls.VersionTLS12,
			ClientCAs:  RequestHeaderCAPool,
			ClientAuth: tls.VerifyClientCertIfGiven,
		},
	}
	if err := srv.ListenAndServeTLS("/etc/pki/rexec/tls.crt", "/etc/pki/rexec/tls.key"); err != nil {
		SysLogger.Fatal().Err(err).Msg("rexec server terminated")
	}
}

// rexecHandler is responsible for rewriting the request to an exec request
// and proxying it back to k8s api
func rexecHandler(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	defer recordRexecSessionStatus(w)

	req, ok := validateRexecRequest(w, r)
	if !ok {
		return
	}

	execParams, ok := parseRexecExecParams(w, r)
	if !ok {
		return
	}

	// An exec request never has a body. The kubelet reads its options with
	// FormValue, so a form body could switch stdin or tty on after we decided
	// from the URL that the session needs no recording.
	if r.ContentLength != 0 || len(r.TransferEncoding) > 0 {
		recordError("request_body")
		http.Error(w, "exec requests must not have a body", http.StatusBadRequest)
		return
	}

	// Interactive sessions are only auditable over WebSocket: the audit tap in
	// TCPLogger parses WebSocket frames, and SPDY streams would be proxied
	// without any keystroke auditing. Reject instead of serving an unaudited
	// session. A client lying about the upgrade type simply fails the upstream
	// WebSocket handshake and gets no session.
	if execParams.needsRecording && !isWebSocketUpgrade(r) {
		recordError("transport")
		SysLogger.Error().
			Str("client_ip", execParams.clientIP).
			Str("user", req.user).
			Str("upgrade", r.Header.Get("Upgrade")).
			Msg("rejected recorded session: interactive exec requires a WebSocket upgrade")
		w.WriteHeader(http.StatusBadRequest)
		if _, err := w.Write([]byte("interactive rexec sessions require the WebSocket protocol (SPDY is not auditable)\n")); err != nil {
			SysLogger.Error().Err(err).Msg("failed to write bad request response")
		}
		return
	}

	if execParams.needsRecording {
		if !recordingSessions.acquire(req.user) {
			recordError("session_limit")
			http.Error(w, "too many recorded sessions", http.StatusServiceUnavailable)
			return
		}
		defer recordingSessions.release(req.user)
	}

	if !prepareRexecProxyRequest(w, r, req) {
		return
	}

	proxy := buildRexecProxy(start)
	cmd := strings.Join(execParams.command, " ")
	if !execParams.needsRecording {
		serveOneoffRexecSession(w, r, proxy, req, execParams, cmd)
		return
	}

	serveRecordingRexecSession(w, r, proxy, req, execParams, cmd)
}

func recordRexecSessionStatus(w http.ResponseWriter) {
	statusCode := http.StatusInternalServerError
	if rec, ok := w.(*statusRecorder); ok {
		if rec.status == 0 {
			statusCode = http.StatusOK
		} else {
			statusCode = rec.status
		}
	}
	recordSession(statusCode)
}

func validateRexecRequest(w http.ResponseWriter, r *http.Request) (rexecRequest, bool) {
	if !verifiedFrontProxy(r) {
		recordError("front_proxy")
		SysLogger.Error().Str("client_ip", getIP(r)).Msg("rejected exec request: missing or untrusted front-proxy client certificate")
		w.WriteHeader(http.StatusUnauthorized)
		if _, err := w.Write([]byte(httpForbidden)); err != nil {
			SysLogger.Error().Err(err).Msg("failed to write forbidden response")
		}
		return rexecRequest{}, false
	}

	pathParams := mux.Vars(r)
	req := rexecRequest{
		namespace: pathParams["namespace"],
		pod:       pathParams["pod"],
		user:      r.Header.Get("X-Remote-User"),
	}
	if req.user == "" || req.namespace == "" || req.pod == "" {
		w.WriteHeader(http.StatusForbidden)
		if _, err := w.Write([]byte(httpForbidden)); err != nil {
			SysLogger.Error().Err(err).Msg("failed to write forbidden response")
		}
		return rexecRequest{}, false
	}

	return req, true
}

func prepareRexecProxyRequest(w http.ResponseWriter, r *http.Request, req rexecRequest) bool {
	r.Header.Add("Kubectl-Command", "kubectl exec")

	if err := ensureValidToken(); err != nil {
		recordError("token")
		SysLogger.Error().Err(err).Msg("failed to check the service account token")
		w.WriteHeader(http.StatusInternalServerError)
		if _, err := w.Write([]byte(httpInternalError)); err != nil {
			SysLogger.Error().Err(err).Msg("failed to write internal error response")
		}
		return false
	}

	r.Header.Add("Authorization", fmt.Sprintf("Bearer %s", token))
	r.Header.Add("Impersonate-User", req.user)
	for _, group := range r.Header.Values("X-Remote-Group") {
		r.Header.Add("Impersonate-Group", group)
	}
	r.Header.Add("Impersonate-Extra-Secret-Sauce", SecretSauce)

	newPath := fmt.Sprintf("api/v1/namespaces/%s/pods/%s/exec", req.namespace, req.pod)
	oldPath := fmt.Sprintf("apis/audit.adyen.internal/v1beta1/namespaces/%s/pods/%s/exec", req.namespace, req.pod)
	r.URL.Path = strings.ReplaceAll(r.URL.Path, oldPath, newPath)
	r.URL.RawPath = strings.ReplaceAll(r.URL.RawPath, oldPath, newPath)
	r.Host = apiServerHost + ":443"
	return true
}

func parseRexecExecParams(w http.ResponseWriter, r *http.Request) (rexecExecParams, bool) {
	params, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		recordError("request_parse")
		w.WriteHeader(http.StatusInternalServerError)
		if _, writeErr := w.Write([]byte(httpInternalError)); writeErr != nil {
			SysLogger.Error().Err(writeErr).Msg("failed to write internal error response")
		}
		return rexecExecParams{}, false
	}

	command, needsRecording, container := parseParams(params)
	return rexecExecParams{
		command:        command,
		needsRecording: needsRecording,
		container:      container,
		clientIP:       getIP(r),
		tty:            isTruthy(params["tty"]),
	}, true
}

func buildRexecProxy(start time.Time) *httputil.ReverseProxy {
	apiServerURL, _ := url.Parse("https://" + apiServerDial)
	proxy := httputil.NewSingleHostReverseProxy(apiServerURL)
	proxy.FlushInterval = -1
	proxy.ModifyResponse = func(*http.Response) error {
		recordSessionStart(time.Since(start))
		return nil
	}
	proxy.ErrorHandler = func(w http.ResponseWriter, _ *http.Request, err error) {
		recordError("proxy")
		SysLogger.Error().Err(err).Msg("reverse proxy error")
		http.Error(w, http.StatusText(http.StatusBadGateway), http.StatusBadGateway)
	}
	return proxy
}

func serveOneoffRexecSession(w http.ResponseWriter, r *http.Request, proxy *httputil.ReverseProxy, req rexecRequest, execParams rexecExecParams, cmd string) {
	activeSessions.WithLabelValues("oneoff").Inc()
	defer activeSessions.WithLabelValues("oneoff").Dec()
	proxy.Transport = apiServerTransport()
	logCommand(cmd, req.user, "oneoff", req.namespace, req.pod, execParams.container, execParams.clientIP)
	proxy.ServeHTTP(w, r)
}

func serveRecordingRexecSession(w http.ResponseWriter, r *http.Request, proxy *httputil.ReverseProxy, req rexecRequest, execParams rexecExecParams, cmd string) {
	activeSessions.WithLabelValues("recording").Inc()
	defer activeSessions.WithLabelValues("recording").Dec()

	ctxid := uuid.New().String()
	info := registerSession(ctxid, req.user, req.namespace, req.pod, execParams.container, execParams.clientIP, execParams.tty)
	defer func() {
		drainAsyncAudits()
		endSession(ctxid)
	}()

	logCommand(cmd, req.user, ctxid, req.namespace, req.pod, execParams.container, execParams.clientIP)
	proxy.Transport = auditedAPIServerTransport(ctxid, info)
	proxy.ServeHTTP(w, r)
}

func ensureValidToken() error {
	SysLogger.Debug().Msg("checking service account token")
	claims, err := parseToken()
	if err != nil {
		SysLogger.Error().Err(err).Msg("failed to check the service account token")
		return err
	}
	expirationTime, err := claims.GetExpirationTime()
	if err != nil {
		SysLogger.Error().Err(err).Msg("failed to get expiration time from service account token")
		return err
	}
	if expirationTime.Before(time.Now().Add(60 * time.Second)) {
		SysLogger.Debug().Msg("service account token is expired, getting a new one")
		tokenSync.Lock()
		err = loadToken()
		tokenSync.Unlock()
		if err != nil {
			SysLogger.Error().Err(err).Msg("failed to load service account token")
			return err
		}
		claims, err = parseToken()
		if err != nil {
			SysLogger.Error().Err(err).Msg("failed to parse the new service account token")
			return err
		}
		expirationTime, err = claims.GetExpirationTime()
		if err != nil {
			SysLogger.Error().Err(err).Msg("failed to get expiration time from the new service account token")
			return err
		}
		if expirationTime.Before(time.Now().Add(60 * time.Second)) {
			SysLogger.Error().Msg("new service account token is also expired")
			return errors.New("new service account token is also expired")
		}
	}
	return nil
}

func webhookHandler(w http.ResponseWriter, r *http.Request) {
	// Deadlines are set before the semaphore check so that the 503 below
	// cannot block on a slow body upload or a client that stops reading, and
	// so that an admitted request cannot hold its slot on a stalled write.
	rc := http.NewResponseController(w)
	deadline := time.Now().Add(webhookIOTimeout)
	if err := rc.SetReadDeadline(deadline); err != nil {
		recordError("webhook_deadline")
		http.Error(w, "webhook read deadline unavailable", http.StatusServiceUnavailable)
		return
	}
	if err := rc.SetWriteDeadline(deadline); err != nil {
		recordError("webhook_deadline")
		http.Error(w, "webhook write deadline unavailable", http.StatusServiceUnavailable)
		return
	}

	// The body is fully received before a shared slot is taken, so a caller
	// that stalls mid-body cannot hold the slots legitimate admission reviews
	// need; buffered bodies are bounded by MaxWebhookBufferedBytes instead.
	body, release, ok := readAdmissionReviewBody(w, r)
	if !ok {
		return
	}
	defer release()

	sem := webhookSemaphore()
	select {
	case sem <- struct{}{}:
		defer func() { <-sem }()
	default:
		recordError("webhook_overloaded")
		w.Header().Set("Retry-After", "1")
		http.Error(w, "too many concurrent webhook requests", http.StatusServiceUnavailable)
		return
	}
	admitExec(w, body)
}

// execHandler is responsible for auditing exec requests and allowing
// the ones coming through rexec api along with allowlisted users
func execHandler(w http.ResponseWriter, r *http.Request) {
	body, release, ok := readAdmissionReviewBody(w, r)
	if !ok {
		return
	}
	defer release()
	admitExec(w, body)
}

// readAdmissionReviewBody buffers the request body in fixed-size chunks,
// charging every chunk after the first against MaxWebhookBufferedBytes before
// allocating it. The returned release func returns the charge and must be
// called once the body is no longer needed.
func readAdmissionReviewBody(w http.ResponseWriter, r *http.Request) (io.Reader, func(), bool) {
	if r.Header.Get("Content-Type") != "application/json" {
		http.Error(w, "Invalid content type", http.StatusUnsupportedMediaType)
		return nil, nil, false
	}

	// Bound the body: AdmissionReview payloads are small, and an unbounded
	// read lets any in-cluster caller exhaust this fail-closed webhook
	// backend's memory.
	body := http.MaxBytesReader(w, r.Body, maxAdmissionReviewBytes)
	var reserved int64
	release := func() { webhookBufferedBytes.Add(-reserved) }
	chunks := [][]byte{make([]byte, 0, webhookBodyChunk)}
	for {
		cur := chunks[len(chunks)-1]
		if len(cur) == cap(cur) {
			if !reserveWebhookBytes(webhookBodyChunk) {
				release()
				recordError("webhook_overloaded")
				w.Header().Set("Retry-After", "1")
				http.Error(w, "too many concurrent webhook requests", http.StatusServiceUnavailable)
				return nil, nil, false
			}
			reserved += webhookBodyChunk
			chunks = append(chunks, make([]byte, 0, webhookBodyChunk))
			continue
		}
		n, err := body.Read(cur[len(cur):cap(cur)])
		chunks[len(chunks)-1] = cur[:len(cur)+n]
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			release()
			var maxBytesErr *http.MaxBytesError
			if errors.As(err, &maxBytesErr) {
				http.Error(w, "Request body too large", http.StatusRequestEntityTooLarge)
				return nil, nil, false
			}
			http.Error(w, fmt.Sprintf("Failed to read request: %v", err), http.StatusBadRequest)
			return nil, nil, false
		}
	}

	readers := make([]io.Reader, len(chunks))
	for i, c := range chunks {
		readers[i] = bytes.NewReader(c)
	}
	return io.MultiReader(readers...), release, true
}

func admitExec(w http.ResponseWriter, body io.Reader) {
	var admissionReview admissionv1.AdmissionReview
	if err := json.NewDecoder(body).Decode(&admissionReview); err != nil {
		http.Error(w, fmt.Sprintf("Failed to decode request: %v", err), http.StatusBadRequest)
		return
	}
	if admissionReview.Request == nil {
		http.Error(w, "Missing AdmissionReview request", http.StatusBadRequest)
		return
	}

	response := admissionv1.AdmissionResponse{
		UID: admissionReview.Request.UID,
	}

	canPass := canPass(admissionReview)

	if admissionReview.Request.Kind.Kind == "PodExecOptions" {
		response.Allowed = canPass
		if canPass {
			webhookDecisionsTotal.WithLabelValues("allowed").Inc()
		} else {
			webhookDecisionsTotal.WithLabelValues("denied").Inc()
		}
		if !canPass {
			response.Result = &metav1.Status{
				Message: "cannot use exec directly, use rexec plugin instead",
			}
		}
	} else {
		response.Allowed = true
	}
	admissionReview.Response = &response
	respBytes, err := json.Marshal(admissionReview)
	if err != nil {
		http.Error(w, fmt.Sprintf("Failed to encode response: %v", err), http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	if _, err := w.Write(respBytes); err != nil {
		SysLogger.Error().Err(err).Msg("failed to write admission response")
	}
}

// canPass checks whether the exec request is allowed
// or not
func canPass(rv admissionv1.AdmissionReview) bool {
	// check for users that have a bypass for validating
	for _, user := range ByPassedUsers {
		if user == rv.Request.UserInfo.Username {
			return true
		}
	}

	// we will check for a shared key so we can validate the request was
	// coming through the rexec endpoint
	sauce, ok := rv.Request.UserInfo.Extra["secret-sauce"]
	if ok {
		if len(sauce) > 0 {
			for _, sauce := range sauce {
				if sauce == SecretSauce {
					return true
				}
			}
		}
	}
	return false
}

// getIP returns the client IP for audit attribution. The only way in is via
// the kube-apiserver aggregator (a verified front-proxy client certificate is
// required), and proxies append the peer IP they observe to X-Forwarded-For —
// so the LAST XFF entry is the client IP the aggregator actually saw. All
// earlier entries come from the client and are trivially spoofed, as is
// X-Real-IP (nothing trustworthy sets it here); both are ignored.
func getIP(r *http.Request) string {
	var last string
	for _, header := range r.Header.Values("X-Forwarded-For") {
		for _, part := range strings.Split(header, ",") {
			if ip := strings.TrimSpace(part); ip != "" {
				last = ip
			}
		}
	}
	if last != "" {
		return last
	}
	if host, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
		return host
	}
	return r.RemoteAddr
}

// isTruthy mirrors the kube-apiserver's boolean query decoding
// (runtime.Convert_Slice_string_To_bool): only an absent parameter, "0", or
// "false" (case-insensitive) is false; every other value, including "1" and
// the empty string, is true. Matching the apiserver exactly is what prevents
// an interactive session from being smuggled past the recording path with a
// spelling like stdin=1.
func isTruthy(values []string) bool {
	if len(values) == 0 {
		return false
	}
	v := values[0]
	return !(v == "0" || strings.EqualFold(v, "false"))
}

// isWebSocketUpgrade reports whether the request is a WebSocket upgrade. It
// mirrors the check the kubelet's wsstream package performs.
func isWebSocketUpgrade(r *http.Request) bool {
	if !strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
		return false
	}
	for _, header := range r.Header[http.CanonicalHeaderKey("Connection")] {
		for _, token := range strings.Split(header, ",") {
			if strings.EqualFold(strings.TrimSpace(token), "upgrade") {
				return true
			}
		}
	}
	return false
}

func parseParams(params url.Values) (command []string, needsRecording bool, container string) {
	// first fetch the command parameters from the url params to check what commands were passed
	// initially to the container
	var ttyRequested, stdinRequested bool
	for key, value := range params {
		if key == "command" {
			command = value
		}
		// a tty session carries interactive keystrokes that must be audited
		if key == "tty" && isTruthy(value) {
			ttyRequested = true
		}
		// stdin (kubectl exec -i) can drive an interactive interpreter such as
		// sh/bash/python without a tty. Without recording it, the entire session
		// would only be logged as its initial command, leaving an unaudited shell.
		if key == "stdin" && isTruthy(value) {
			stdinRequested = true
		}
		// check for container param
		if key == "container" && len(value) > 0 {
			container = value[0]
		}
	}
	return command, ttyRequested || stdinRequested, container
}
