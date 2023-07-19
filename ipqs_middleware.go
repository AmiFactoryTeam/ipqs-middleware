package ipqs_middleware

import (
	"context"
	"encoding/json"
	"fmt"
	"github.com/go-redis/redis/v8"
	"github.com/joho/godotenv"
	"html/template"
	"io"
	"log"
	"net/http"
	"os"
	"strconv"
	"time"
)

const (
	Acceptable    = "1"
	NotAcceptable = "0"
)

type MiddlewareConfig struct {
	IPQSKey      string
	ResponseType string // html or json
	RedisHost    string
	RedisPort    string
	RedisDB      int
	IPCacheTTL   time.Duration
	TemplatePath string
}

type Middleware struct {
	ctx    context.Context
	next   http.Handler
	Config MiddlewareConfig
	redis  *redis.Client
}

type IPQSRecord struct {
	FraudScore int  `json:"fraud_score"`
	VPN        bool `json:"vpn"`
	Tor        bool `json:"tor"`
	Proxy      bool `json:"proxy"`
}

type ErrorResponse struct {
	Error string `json:"error"`
}

func NewConfig() MiddlewareConfig {
	err := godotenv.Load()
	if err != nil {
		log.Fatal("Error loading .env file")
	}

	ipqsKey := os.Getenv("IPQS_KEY")
	responseType := os.Getenv("RESPONSE_TYPE")
	redisHost := os.Getenv("REDIS_HOST")
	redisPort := os.Getenv("REDIS_PORT")
	redisDBStr := os.Getenv("REDIS_DB")
	ipCacheTTLStr := os.Getenv("IP_CACHE_TTL")
	templatePath := os.Getenv("TEMPLATE_PATH")

	redisDB, err := strconv.Atoi(redisDBStr)
	if err != nil {
		panic("Failed to parse REDIS_DB.")
	}

	ipCacheTTL, err := time.ParseDuration(ipCacheTTLStr)
	if err != nil {
		panic("Failed to parse IP_CACHE_TTL.")
	}

	return MiddlewareConfig{
		IPQSKey:      ipqsKey,
		ResponseType: responseType,
		RedisHost:    redisHost,
		RedisPort:    redisPort,
		RedisDB:      redisDB,
		IPCacheTTL:   ipCacheTTL,
		TemplatePath: templatePath,
	}
}

func NewMiddleware(ctx context.Context, next http.Handler) (*Middleware, error) {
	config := NewConfig()

	redisClient := redis.NewClient(&redis.Options{
		Addr: config.RedisHost + ":" + config.RedisPort,
		DB:   config.RedisDB,
	})

	return &Middleware{
		ctx:    ctx,
		next:   next,
		Config: config,
		redis:  redisClient,
	}, nil
}

func (m *Middleware) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	ip := r.RemoteAddr

	if !m.IsTrustedIP(ip) {
		switch m.Config.ResponseType {
		case "json":
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(403)
			responseBody := ErrorResponse{
				Error: "unsecure__network",
			}
			err := json.NewEncoder(w).Encode(responseBody)
			if err != nil {
				log.Printf("Failed to encode response body: %s", err)
			}
			return
		case "html":
			w.Header().Set("Content-Type", "text/html")
			tmplTemplate, err := os.ReadFile(m.Config.TemplatePath)
			if err != nil {
				log.Printf("Failed to read template file: %s", err)
				w.WriteHeader(500)
				return
			}
			tmpl, err := template.New("index").Parse(string(tmplTemplate))
			if err != nil {
				log.Printf("Failed to parse template: %s", err)
				w.WriteHeader(500)
				return
			}
			err = tmpl.Execute(w, nil)
			if err != nil {
				log.Printf("Failed to execute template: %s", err)
				w.WriteHeader(500)
				return
			}
			return
		default:
			w.WriteHeader(403)
			return
		}
	}

	m.next.ServeHTTP(w, r)
}

func (m *Middleware) IsTrustedIP(ip string) bool {
	keyIP := "ipqs:" + ip

	res, err := m.redis.Get(m.ctx, keyIP).Result()
	if err == redis.Nil {
		ipqsResult, err := m.fetchIPQS(ip)
		if err != nil {
			log.Printf("Failed to fetch IPQS record: %s", err)
			return false
		}
		var rating string

		if ipqsResult.FraudScore <= 75 && !ipqsResult.VPN && !ipqsResult.Tor && !ipqsResult.Proxy {
			rating = Acceptable
		} else {
			rating = NotAcceptable
		}
		m.redis.Set(m.ctx, keyIP, rating, m.Config.IPCacheTTL)
		return rating == Acceptable
	}
	return res == Acceptable
}

func (m *Middleware) fetchIPQS(ip string) (*IPQSRecord, error) {
	url := fmt.Sprintf("https://www.ipqualityscore.com/api/json/ip/%s/%s", m.Config.IPQSKey, ip)
	resp, err := http.Get(url)
	if err != nil {
		return nil, err
	}
	defer func(Body io.ReadCloser) {
		err := Body.Close()
		if err != nil {
			log.Printf("Failed to close response body: %s", err)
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

	log.Printf("IPQS response: %+v", ipqsResponse)

	return &ipqsResponse, nil
}
