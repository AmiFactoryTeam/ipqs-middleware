package ipqs_middleware

import (
	"context"
	"encoding/json"
	"fmt"
	"github.com/bradfitz/gomemcache/memcache"
	"io"
	"log"
	"net/http"
	"strconv"
	"time"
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
	IPQSAPIKey    string
	RespType      ResponseType
	RedisHost     string
	RedisPort     string
	RedisDB       int
	CacheTTL      time.Duration
	ErrorPagePath string
}

type IPQSMiddleware struct {
	name       string
	next       http.Handler
	mc         *memcache.Client
	ipqsAPIKey string
	respType   ResponseType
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

func CreateConfig() *Config {
	//err := godotenv.Load()
	//if err != nil {
	//	log.Fatal("Error loading .env file")
	//}

	ipqsKey := "" //os.Getenv("IPQS_KEY")
	//respType := os.Getenv("RESPONSE_TYPE")
	redisHost := "127.0.0.1"  // os.Getenv("REDIS_HOST")
	redisPort := "6379"       // os.Getenv("REDIS_PORT")
	redisDBStr := "0"         // os.Getenv("REDIS_DB")
	ipCacheTTL := time.Minute // os.Getenv("IP_CACHE_TTL")
	templatePath := ""        //os.Getenv("TEMPLATE_PATH")

	redisDB, err := strconv.Atoi(redisDBStr)
	if err != nil {
		panic("Failed to parse REDIS_DB.")
	}

	//ipCacheTTL, err := time.ParseDuration(ipCacheTTLStr)
	//if err != nil {
	//	panic("Failed to parse IP_CACHE_TTL.")
	//}

	return &Config{
		IPQSAPIKey: ipqsKey,
		//RespType:      respType,
		RedisHost:     redisHost,
		RedisPort:     redisPort,
		RedisDB:       redisDB,
		CacheTTL:      ipCacheTTL,
		ErrorPagePath: templatePath,
	}
}

func New(ctx context.Context, next http.Handler, config *Config, name string) (http.Handler, error) {
	//config := NewConfig()

	mc := memcache.New("memcached:11211")
	//mc.Set(&memcache.Item{Key: "foo", Value: []byte("my value")})

	//_, _ = mc.Get("foo")

	//redisClient := redis.NewClient(&redis.Options{
	//	Addr: config.RedisHost + ":" + config.RedisPort,
	//	DB:   config.RedisDB,
	//})

	return &IPQSMiddleware{
		//ctx:    ctx,
		name:       name,
		next:       next,
		mc:         mc,
		ipqsAPIKey: config.IPQSAPIKey,
		//Config: config,
		//redis:  redisClient,
	}, nil
}

func (m *IPQSMiddleware) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	ip := r.RemoteAddr

	if m.IsTrustedIP(ip) {
		m.next.ServeHTTP(w, r)
		return
	}

	switch m.respType {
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
		//tmplTemplate, err := os.ReadFile(m.Config.ErrorPagePath)
		//if err != nil {
		//	log.Printf("Failed to read template file: %s", err)
		//	w.WriteHeader(500)
		//	return
		//}
		//tmpl, err := template.New("index").Parse(string(tmplTemplate))
		//if err != nil {
		//	log.Printf("Failed to parse template: %s", err)
		//	w.WriteHeader(500)
		//	return
		//}
		//err = tmpl.Execute(w, nil)
		//if err != nil {
		//	log.Printf("Failed to execute template: %s", err)
		//	w.WriteHeader(500)
		//	return
		//}
		return
	default:
		w.WriteHeader(403)
		return
	}

	m.next.ServeHTTP(w, r)
}

func (m *IPQSMiddleware) IsTrustedIP(ip string) bool {
	//keyIP := "ipqs:" + ip

	//var ctx = context.TODO()
	//res, err := m.redis.Get(ctx, keyIP).Result()
	//if err == redis.Nil {
	//	ipqsResult, err := m.fetchIPQS(ip)
	//	if err != nil {
	//		log.Printf("Failed to fetch IPQS record: %s", err)
	//		return false
	//	}
	//	var rating string
	//
	//	if ipqsResult.FraudScore <= 75 && !ipqsResult.VPN && !ipqsResult.Tor && !ipqsResult.Proxy {
	//		rating = Acceptable
	//	} else {
	//		rating = NotAcceptable
	//	}
	//	m.redis.Set(ctx, keyIP, rating, m.Config.CacheTTL)
	//	return rating == Acceptable
	//}
	return false //res == Acceptable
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
