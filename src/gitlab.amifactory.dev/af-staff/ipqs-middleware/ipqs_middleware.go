package ipqs_middleware

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"time"

	"fmt"
	"github.com/bradfitz/gomemcache/memcache"
	"html/template"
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
	chacheTTL     time.Duration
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
	ipqsKey := ""
	respType := ResponseTypeJson
	memcacheHost := ""
	memcachePort := ""
	ipCacheTTL := "1h"
	templatePath := ""

	return &Config{
		IPQSAPIKey:    ipqsKey,
		RespType:      respType,
		MemcacheHost:  memcacheHost,
		MemcachePort:  memcachePort,
		CacheTTL:      ipCacheTTL,
		ErrorPagePath: templatePath,
	}
}

func New(ctx context.Context, next http.Handler, config *Config, name string) (http.Handler, error) {
	os.Stdout.WriteString("New Is Called\n")

	var storage Storage

	if config.MemcacheHost == "" || config.MemcachePort == "" {
		var cause string
		if config.MemcacheHost == "" {
			cause = "memcache host is empty"
		} else {
			cause = "memcache port is empty"
		}
		return nil, fmt.Errorf("failed to configure memcache: %s", cause)
	}

	if config.MemcachePort == "" && config.MemcacheHost == "" {
		storage = NewInMemoryStorage()
	} else {
		cacheUrl := fmt.Sprintf("%s:%s", config.MemcacheHost, config.MemcachePort)
		storage = NewMemcacheStorage(cacheUrl)
	}

	ttl, err := time.ParseDuration(config.CacheTTL)
	if err != nil {
		return nil, fmt.Errorf("failed to parse cache ttl: %s", err)
	}

	os.Stdout.WriteString(fmt.Sprintf("New Is Ok %v\n", config))

	m := IPQSMiddleware{
		ctx:           ctx,
		name:          name,
		next:          next,
		respType:      config.RespType,
		ipqsAPIKey:    config.IPQSAPIKey,
		chacheTTL:     ttl,
		storage:       storage,
		ErrorPagePath: config.ErrorPagePath,
	}

	return &m, nil
}

func (m *IPQSMiddleware) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	os.Stderr.WriteString("Hello!")

	ip, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		os.Stderr.WriteString("Fail to get remote IP")
		w.WriteHeader(403)
		return
	}

	if m.IsTrustedIP(ip) {
		m.next.ServeHTTP(w, r)
		return
	} else {
		switch m.respType {
		case ResponseTypeJson:
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(403)
			responseBody := ErrorResponse{
				Error: []string{"unsecure__network"},
			}
			err := json.NewEncoder(w).Encode(responseBody)
			if err != nil {
				os.Stderr.WriteString(fmt.Sprintf("Failed to encode response body: %s", err))
			}
			return
		case ResponseTypeHtml:
			w.Header().Set("Content-Type", "text/html")
			tmplTemplate, err := os.ReadFile(m.ErrorPagePath)
			if err != nil {
				os.Stderr.WriteString(fmt.Sprintf("Failed to read template file: %s", err))
				w.WriteHeader(500)
				return
			}
			tmpl, err := template.New("index").Parse(string(tmplTemplate))
			if err != nil {
				os.Stderr.WriteString(fmt.Sprintf("Failed to parse template: %s", err))
				w.WriteHeader(500)
				return
			}
			err = tmpl.Execute(w, nil)
			if err != nil {
				os.Stderr.WriteString(fmt.Sprintf("Failed to execute template: %s", err))
				w.WriteHeader(500)
				return
			}
		default:
			w.WriteHeader(403)
			return
		}
	}
}

func (m *IPQSMiddleware) IsTrustedIP(ip string) bool {
	keyIP := "ipqs:" + ip

	res, err := m.storage.Get(keyIP)
	if err != nil {
		os.Stderr.WriteString(fmt.Sprintf("Err %v", err))
		switch err {
		case memcache.ErrCacheMiss:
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
			err = m.storage.Set(keyIP, rating, m.chacheTTL)
			if err != nil {
				os.Stderr.WriteString(fmt.Sprintf("Failed to set cache: %s", err))
			}
			return rating == Acceptable

		default:
			os.Stderr.WriteString(fmt.Sprintf("Failed to get cache: %s", err))
			return true
		}

	}
	return string(res) == Acceptable
}

func (m *IPQSMiddleware) fetchIPQS(ip string) (*IPQSRecord, error) {
	url := fmt.Sprintf("https://www.ipqualityscore.com/api/json/ip/%s/%s", m.ipqsAPIKey, ip)
	resp, err := http.Get(url)
	if err != nil {
		return nil, err
	}
	defer func(Body io.ReadCloser) {
		err := Body.Close()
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

	os.Stdout.WriteString(fmt.Sprintf("IPQS response: %+v", ipqsResponse))

	return &ipqsResponse, nil
}
