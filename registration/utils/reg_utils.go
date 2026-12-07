package utils

import (
	"context"
	"my_go_project/redisClient"
	"time"
)

func СheckTokenInBlackList(token string) bool {
	redisClient := redisClient.GetRedisClient()
	_, err := redisClient.Client.Get(context.Background(), token).Result()
	return err == nil
}

func SetTokenInBlackList(token string) bool {
	redisClient := redisClient.GetRedisClient()
	err := redisClient.Client.Set(context.Background(), token, "1", time.Hour*24).Err()
	return err == nil
}
