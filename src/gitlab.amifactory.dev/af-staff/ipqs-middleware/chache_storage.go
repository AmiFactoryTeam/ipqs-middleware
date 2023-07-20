package ipqs_middleware

import (
	"github.com/bradfitz/gomemcache/memcache"
	"sync"
	"time"
)

type Storage interface {
	Get(key string) (string, error)
	Set(key, value string, expiration time.Duration) error
}

type MemcacheStorage struct {
	mcUrl string
}

func NewMemcacheStorage(mcUrl string) *MemcacheStorage {
	return &MemcacheStorage{
		mcUrl: mcUrl,
	}
}

func (ms *MemcacheStorage) Get(key string) (string, error) {
	c := memcache.New(ms.mcUrl)
	item, err := c.Get(key)
	if err != nil {
		return "", err
	}
	return string(item.Value), nil
}

func (ms *MemcacheStorage) Set(key, value string, expiration time.Duration) error {
	c := memcache.New(ms.mcUrl)
	return c.Set(&memcache.Item{
		Key:        key,
		Value:      []byte(value),
		Expiration: int32(expiration.Seconds()),
	})
}

type InMemoryStorage struct {
	data map[string]string
	mu   sync.RWMutex
}

func NewInMemoryStorage() *InMemoryStorage {
	return &InMemoryStorage{
		data: make(map[string]string),
	}
}

func (ims *InMemoryStorage) Get(key string) (string, error) {
	ims.mu.RLock()
	defer ims.mu.RUnlock()

	value, ok := ims.data[key]
	if !ok {
		return "", memcache.ErrCacheMiss
	}
	return value, nil
}

func (ims *InMemoryStorage) Set(key, value string, expiration time.Duration) error {
	ims.mu.Lock()
	defer ims.mu.Unlock()

	ims.data[key] = value
	return nil
}
