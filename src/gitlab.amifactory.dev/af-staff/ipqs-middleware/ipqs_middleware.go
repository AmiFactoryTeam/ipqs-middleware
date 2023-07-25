package ipqs_middleware

import (
	"context"
	"encoding/json"
	"html/template"
	"io"
	"net"
	"time"

	"fmt"
	"net/http"
	"os"
)

const (
	Acceptable    = "1"
	NotAcceptable = "0"
)

type ResponseType string

const (
	ResponseTypeJson ResponseType = "json"
	ResponseTypeHtml ResponseType = "html"
)

type Config struct {
	IPQSAPIKey    string       `json:"ipqsapiKey"`
	RespType      ResponseType `json:"responseType"`
	MemcacheHost  string       `json:"memcacheHost"`
	MemcachePort  string       `json:"memcachePort"`
	CacheTTL      string       `json:"cacheTTL"`
	ErrorPagePath string       `json:"error-page-path,omitempty"`
}

type IPQSMiddleware struct {
	name          string
	next          http.Handler
	ctx           context.Context
	ipqsAPIKey    string
	cacheTTL      time.Duration
	respType      ResponseType
	storage       Storage
	ErrorPagePath string
}

type IPQSRecord struct {
	FraudScore int  `json:"fraud_score"`
	VPN        bool `json:"vpn"`
	Tor        bool `json:"tor"`
	Proxy      bool `json:"proxy"`
}

type ErrorResponse struct {
	Error []string `json:"error"`
}

func CreateConfig() *Config {
	return &Config{
		IPQSAPIKey:    "",
		RespType:      ResponseTypeJson,
		MemcacheHost:  "",
		MemcachePort:  "",
		CacheTTL:      "1h",
		ErrorPagePath: "",
	}
}

func New(ctx context.Context, next http.Handler, config *Config, name string) (http.Handler, error) {
	var storage Storage

	if config.MemcachePort != "" && config.MemcacheHost != "" {
		cacheUrl := fmt.Sprintf("%s:%s", config.MemcacheHost, config.MemcachePort)
		storage = NewMemcacheStorage(cacheUrl)
	} else {
		storage = NewInMemoryStorage()
	}

	ttl, err := time.ParseDuration(config.CacheTTL)
	if err != nil {
		return nil, fmt.Errorf("failed to parse cache ttl: %s", err)
	}

	if config.RespType == ResponseTypeHtml && config.ErrorPagePath == "" {
		config.RespType = ResponseTypeJson
	}

	m := IPQSMiddleware{
		ctx:           ctx,
		name:          name,
		next:          next,
		respType:      config.RespType,
		ipqsAPIKey:    config.IPQSAPIKey,
		cacheTTL:      ttl,
		storage:       storage,
		ErrorPagePath: config.ErrorPagePath,
	}

	return &m, nil
}

func (m *IPQSMiddleware) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	ip, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		os.Stderr.WriteString("Fail to get remote IP")
		w.WriteHeader(403)
		return
	}

	if m.isTrustedIP(ip) {
		m.next.ServeHTTP(w, r)
		return
	}

	switch m.respType {
	case ResponseTypeJson:
		m.sendJsonErrorResponse(w, http.StatusForbidden, "unsecure__network")
		return
	case ResponseTypeHtml:
		err := m.sendHTMLErrorResponse(w, http.StatusForbidden)
		if err != nil {
			m.sendJsonErrorResponse(w, http.StatusForbidden, "unsecure__network")
		}
		return
	default:
		w.WriteHeader(403)
		return
	}
}

func (m *IPQSMiddleware) isTrustedIP(ip string) bool {
	keyIP := "ipqs:" + ip

	res, err := m.storage.Get(keyIP)
	if err != nil {
		os.Stderr.WriteString(fmt.Sprintf("Err %v", err))
		switch err {
		case ErrKeyIsMissed:
			ipqsResult, err := m.fetchIPQS(ip)
			if err != nil {
				os.Stderr.WriteString(fmt.Sprintf("Failed to fetch IPQS record: %s", err))
				return true
			}
			var rating string

			if ipqsResult.FraudScore <= 75 && !ipqsResult.VPN && !ipqsResult.Tor && !ipqsResult.Proxy {
				rating = Acceptable
			} else {
				rating = NotAcceptable
			}
			err = m.storage.Set(keyIP, rating, m.cacheTTL)
			if err != nil {
				os.Stderr.WriteString(fmt.Sprintf("Failed to set cache: %s", err))
			}
			return rating == Acceptable

		default:
			os.Stderr.WriteString(fmt.Sprintf("Failed to get cache: %s", err))
			return true
		}

	}
	return res == Acceptable
}

func (m *IPQSMiddleware) fetchIPQS(ip string) (*IPQSRecord, error) {
	url := fmt.Sprintf("https://www.ipqualityscore.com/api/json/ip/%s/%s", m.ipqsAPIKey, ip)
	resp, err := http.Get(url)
	if err != nil {
		return nil, err
	}
	defer func(body io.ReadCloser) {
		err := body.Close()
		if err != nil {
			os.Stderr.WriteString(fmt.Sprintf("Failed to close response body: %s", err))
		}
	}(resp.Body)

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("IPQS request failed with status %s", resp.Status)
	}

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}

	var ipqsResponse IPQSRecord

	if err := json.Unmarshal(body, &ipqsResponse); err != nil {
		return nil, err
	}

	os.Stdout.WriteString(fmt.Sprintf("IPQS response: %+v\n", ipqsResponse))

	return &ipqsResponse, nil
}

func (m *IPQSMiddleware) sendJsonErrorResponse(w http.ResponseWriter, statusCode int, errorMessage string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(statusCode)

	responseBody := ErrorResponse{
		Error: []string{errorMessage},
	}

	err := json.NewEncoder(w).Encode(responseBody)
	if err != nil {
		os.Stderr.WriteString(fmt.Sprintf("Failed to encode error response: %s", err))
	}
}

func (m *IPQSMiddleware) sendHTMLErrorResponse(w http.ResponseWriter, statusCode int) error {
	w.Header().Set("Content-Type", "text/html")
	tmplTemplate, err := os.ReadFile(m.ErrorPagePath)
	if err != nil {
		os.Stderr.WriteString(fmt.Sprintf("Failed to read template file: %s", err))
		return err
	}
	tmpl, err := template.New("index").Parse(string(tmplTemplate))
	if err != nil {
		os.Stderr.WriteString(fmt.Sprintf("Failed to parse template: %s", err))
		return err
	}
	err = tmpl.Execute(w, nil)
	if err != nil {
		os.Stderr.WriteString(fmt.Sprintf("Failed to execute template: %s", err))
		return err
	}
	w.WriteHeader(statusCode)
	return nil
}
