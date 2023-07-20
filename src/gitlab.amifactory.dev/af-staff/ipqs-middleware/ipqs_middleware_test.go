package ipqs_middleware_test

import (
	"context"
	ipqs "ipqs-middleware"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestMiddleware_ServeHTTP(t *testing.T) {
	ctx := context.Background()
	testHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
	})

	reqUntrusted := httptest.NewRequest("GET", "/", nil)
	reqUntrusted.RemoteAddr = "91.235.69.206:1234"

	reqTrusted := httptest.NewRequest("GET", "/", nil)
	reqTrusted.RemoteAddr = "127.0.0.1:1234"

	rr := httptest.NewRecorder()

	middleware, err := ipqs.NewMiddleware(ctx, testHandler)
	if err != nil {
		t.Fatal(err)
	}

	middleware.Config.ResponseType = "json"
	middleware.ServeHTTP(rr, reqUntrusted)
	if rr.Code != http.StatusOK {
		t.Errorf("Expected status 403, got %d", rr.Code)
	}

	middleware.Config.ResponseType = "json"
	middleware.ServeHTTP(rr, reqTrusted)
	if rr.Code != http.StatusOK {
		t.Errorf("Expected status 200, got %d", rr.Code)
	}
}

func TestMiddleware_isTrustedIP(t *testing.T) {
	ctx := context.Background()
	testHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	middleware, _ := ipqs.NewMiddleware(ctx, testHandler)

	untrustedIP := "127.0.0.1"
	isTrusted := middleware.IsTrustedIP(untrustedIP)
	if isTrusted {
		t.Errorf("Expected untrusted IP to return false, got true")
	}

	trustedIP := "91.235.69.206"

	isTrusted = middleware.IsTrustedIP(trustedIP)
	if !isTrusted {
		t.Errorf("Expected trusted IP to return true, got false")
	}

	isTrusted = middleware.IsTrustedIP(trustedIP)
	if !isTrusted {
		t.Errorf("Expected trusted IP to return true, got false")
	}
}
