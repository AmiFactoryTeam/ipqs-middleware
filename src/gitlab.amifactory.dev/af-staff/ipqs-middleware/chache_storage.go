package ipqs_middleware

import (
	"github.com/bradfitz/gomemcache/memcache"
	"sync"
	"time"
)

type Storage interface {
	Get(key string) (interface{}, error)
	Set(key, value string, expiration time.Duration) error
}

type MemcacheStorage struct {
	mcUrl string
}

type InMemoryStorage struct {
	data map[string]string
	mu   sync.RWMutex
}

func NewMemcacheStorage(mcUrl string) *MemcacheStorage {
	return &MemcacheStorage{
		mcUrl: mcUrl,
	}
}

func (ms *MemcacheStorage) Get(key string) (interface{}, error) {
	c := memcache.New(ms.mcUrl)
	item, err := c.Get(key)
	if err != nil {
		return nil, ErrKeyIsMissed
	}
	return string(item.Value), nil
}

func (ms *MemcacheStorage) Set(key, value string, expiration time.Duration) error {
	c := memcache.New(ms.mcUrl)
	err := c.Set(&memcache.Item{
		Key:        key,
		Value:      []byte(value),
		Expiration: int32(expiration.Seconds()),
	})
	if err != nil {
		return ErrKeyNotSet
	}
	return nil
}

func NewInMemoryStorage() *InMemoryStorage {
	return &InMemoryStorage{
		data: make(map[string]string),
	}
}

func (ims *InMemoryStorage) Get(key string) (interface{}, error) {
	ims.mu.RLock()
	defer ims.mu.RUnlock()

	value, ok := ims.data[key]
	if !ok {
		return nil, ErrKeyIsMissed
	}
	return value, nil
}

func (ims *InMemoryStorage) Set(key, value string, expiration time.Duration) error {
	ims.mu.Lock()
	defer ims.mu.Unlock()

	ims.data[key] = value
	return nil
}
