package client

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func serve(t *testing.T, code int, body string) *Client {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(code)
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)
	return New(srv.URL)
}

func TestVerifyReportsBrokenChainAsError(t *testing.T) {
	c := serve(t, http.StatusConflict, `{"ok":false,"bad_seq":3,"detail":"chain link broken"}`)
	out, err := c.Verify()
	if err == nil {
		t.Fatal("a 409 from /v1/verify must be returned as an error")
	}
	if out["ok"] != false {
		t.Fatalf("the verify result should still be returned, got %v", out)
	}
}

func TestVerifyOK(t *testing.T) {
	c := serve(t, http.StatusOK, `{"ok":true,"events_checked":4}`)
	out, err := c.Verify()
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if out["ok"] != true {
		t.Fatalf("got %v", out)
	}
}

func TestCheckpointRejectedByServerIsAnError(t *testing.T) {
	c := serve(t, http.StatusConflict, `{"error":"store: nothing to checkpoint"}`)
	if _, err := c.Checkpoint(); err == nil {
		t.Fatal("a 409 from /v1/checkpoint must be returned as an error")
	}
}

func TestCheckpointCreated(t *testing.T) {
	c := serve(t, http.StatusCreated, `{"id":1,"through_seq":0}`)
	out, err := c.Checkpoint()
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if out["id"] != float64(1) {
		t.Fatalf("got %v", out)
	}
}

func TestLogRejectedIsAnError(t *testing.T) {
	c := serve(t, http.StatusBadRequest, `{"error":"actor and action are required"}`)
	if _, err := c.Log(Event{}); err == nil {
		t.Fatal("expected an error for a 400 response")
	}
}
