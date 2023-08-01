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
	reqUntrusted.RemoteAddr = "23.254.11.126:1234"

	reqTrusted := httptest.NewRequest("GET", "/", nil)
	reqTrusted.RemoteAddr = "91.235.69.206:1234"

	rr := httptest.NewRecorder()

	config := *ipqs.CreateConfig()
	config.RespType = ipqs.ResponseTypeJson
	config.CacheTTL = "1h"

	middleware, err := ipqs.New(ctx, testHandler, &config, "IPQSMiddleware")
	if err != nil {
		t.Fatal(err)
	}

	middleware.ServeHTTP(rr, reqUntrusted)
	if rr.Code != http.StatusForbidden {
		t.Errorf("Expected status 403, got %d", rr.Code)
	}
	middleware.ServeHTTP(rr, reqTrusted)
	if rr.Code != http.StatusOK {
		t.Errorf("Expected status 200, got %d", rr.Code)
	}
}
