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
	data map[string]CachedValue
	mu   sync.RWMutex
}

type CachedValue struct {
	Value     string
	ExpiresAt time.Time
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

func (ms *MemcacheStorage) Set(key string, value string, expiration time.Duration) error {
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
		data: make(map[string]CachedValue),
	}
}

func (ims *InMemoryStorage) Get(key string) (interface{}, error) {
	ims.mu.RLock()
	defer ims.mu.RUnlock()

	value, ok := ims.data[key]
	if !ok {
		return nil, ErrKeyIsMissed
	}

	if value.ExpiresAt.Before(time.Now()) {
		delete(ims.data, key)
		return nil, ErrKeyIsMissed
	}

	return value.Value, nil
}

func (ims *InMemoryStorage) Set(key string, value string, expiration time.Duration) error {
	ims.mu.Lock()
	defer ims.mu.Unlock()

	newCachedValue := CachedValue{
		Value:     value,
		ExpiresAt: time.Now().Add(expiration),
	}

	ims.data[key] = newCachedValue
	return nil
}
