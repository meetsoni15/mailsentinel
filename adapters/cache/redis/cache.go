// Package redis implements mailsentinel.CacheBackend and distributed rate limiting using go-redis.
package redis

import (
	"context"
	"errors"
	"fmt"
	"time"

	goredis "github.com/redis/go-redis/v9"

	ms "github.com/meetsoni15/mailsentinel/pkg/mailsentinel"
)

// Cache implements mailsentinel.CacheBackend on top of Redis.
type Cache struct {
	client *goredis.Client
	prefix string
}

// NewCache connects to Redis and returns a Cache instance.
func NewCache(addr, password string, db int, prefix string) *Cache {
	if prefix == "" {
		prefix = "mailsentinel:"
	}
	client := goredis.NewClient(&goredis.Options{
		Addr:     addr,
		Password: password,
		DB:       db,
	})
	return &Cache{client: client, prefix: prefix}
}

// Ping verifies Redis connectivity.
func (c *Cache) Ping(ctx context.Context) error {
	return c.client.Ping(ctx).Err()
}

// Close closes the underlying Redis client.
func (c *Cache) Close() error {
	return c.client.Close()
}

func (c *Cache) key(k string) string {
	return c.prefix + k
}

// Get retrieves a cached byte slice or returns ErrNoRecord when missing.
func (c *Cache) Get(ctx context.Context, key string) ([]byte, error) {
	val, err := c.client.Get(ctx, c.key(key)).Bytes()
	if errors.Is(err, goredis.Nil) {
		return nil, ms.ErrNoRecord
	}
	return val, err
}

// Set stores a value in Redis with the specified TTL.
func (c *Cache) Set(ctx context.Context, key string, value []byte, ttl time.Duration) error {
	return c.client.Set(ctx, c.key(key), value, ttl).Err()
}

// Delete removes a key from Redis.
func (c *Cache) Delete(ctx context.Context, key string) error {
	return c.client.Del(ctx, c.key(key)).Err()
}

// AllowFixedWindow checks and increments a fixed-window rate limit counter.
func (c *Cache) AllowFixedWindow(ctx context.Context, subject string, limit int, window time.Duration) (allowed bool, remaining int, err error) {
	if limit <= 0 {
		return true, 0, nil
	}
	bucket := time.Now().UTC().Unix() / int64(window.Seconds())
	k := fmt.Sprintf("%srl:%s:%d", c.prefix, subject, bucket)

	pipe := c.client.TxPipeline()
	incr := pipe.Incr(ctx, k)
	pipe.Expire(ctx, k, window+time.Second)
	if _, err := pipe.Exec(ctx); err != nil {
		return false, 0, err
	}

	count := int(incr.Val())
	if count > limit {
		return false, 0, nil
	}
	return true, limit - count, nil
}
