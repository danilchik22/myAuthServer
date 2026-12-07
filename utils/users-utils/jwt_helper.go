package utils

import (
	"crypto/ecdsa"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"io/ioutil"
	"my_go_project/config"
	"net/http"
	"strings"
	"time"

	regUtils "my_go_project/registration/utils"

	"github.com/dgrijalva/jwt-go"
	"github.com/gin-gonic/gin"
)

type ParsedToken struct {
	Claims jwt.MapClaims
	Valid  bool
}

func TokenMiddleware() gin.HandlerFunc {
	return func(ctx *gin.Context) {
		tokenString := ctx.GetHeader("Authorization")
		if tokenString == "" {
			ctx.JSON(http.StatusUnauthorized, gin.H{
				"error": "Token was missed",
			})
			ctx.Abort()
			return
		}
		tokenString = strings.TrimPrefix(tokenString, "Bearer ")
		if in_black_list := regUtils.СheckTokenInBlackList(tokenString); in_black_list {
			ctx.JSON(http.StatusUnauthorized, gin.H{
				"error": "Token is in black list",
			})
			ctx.Abort()
			return
		}
		token, err := jwt.Parse(tokenString, func(token *jwt.Token) (interface{}, error) {
			if _, ok := token.Method.(*jwt.SigningMethodECDSA); !ok {
				return nil, fmt.Errorf("method JWT not allowed: %v", token.Header["alg"])
			}
			publicKey, err := LoadPublicKey("access")
			if err != nil {
				return "", err
			}
			return publicKey, nil
		})
		if err != nil || !token.Valid {
			ctx.JSON(http.StatusUnauthorized, gin.H{
				"error": "Token is not valid",
			})
			ctx.Abort()
			return
		}
		ctx.Next()
	}
}

func CreateAccessToken(username string) (string, error) {
	claims := jwt.MapClaims{
		"username": username,
		"exp":      time.Now().Add(time.Minute * 60).Unix(),
	}
	token := jwt.NewWithClaims(jwt.SigningMethodES256, claims)
	privateKey, err := LoadSecretKey("access")
	if err != nil {
		return "", err
	}
	return token.SignedString(privateKey)
}

func CreateRefreshToken(username string) (string, error) {
	claims := jwt.MapClaims{
		"username": username,
		"exp":      time.Now().Add(time.Hour * 24 * 30).Unix(),
	}
	token := jwt.NewWithClaims(jwt.SigningMethodES256, claims)
	privateKey, err := LoadSecretKey("refresh")
	if err != nil {
		return "", err
	}
	return token.SignedString(privateKey)
}

func LoadSecretKey(typeKey string) (*ecdsa.PrivateKey, error) {
	cfg := config.GetConfig()
	var secretKey string
	if typeKey == "refresh" {
		secretKey = cfg.SecretKeyForRefresh
	} else if typeKey == "access" {
		secretKey = cfg.SecretKeyForAccess
	} else {
		return nil, fmt.Errorf("Wrong argument for token type")
	}

	pemData, err := ioutil.ReadFile(secretKey)
	if err != nil {
		return nil, fmt.Errorf("error reading private key file: %w", err)
	}
	block, _ := pem.Decode(pemData)
	if block == nil || block.Type != "EC PRIVATE KEY" {
		return nil, fmt.Errorf("failed to decode PEM block containing the private key")
	}

	privateKey, err := x509.ParseECPrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("error parsing private key: %w", err)
	}
	return privateKey, nil
}

func LoadPublicKey(typeKey string) (*ecdsa.PublicKey, error) {
	cfg := config.GetConfig()
	var pathPublicKey string
	if typeKey == "refresh" {
		pathPublicKey = cfg.PublicKeyForRefresh
	} else if typeKey == "access" {
		pathPublicKey = cfg.PublicKeyForAccess
	} else {
		return nil, fmt.Errorf("Wrong argument for token type")
	}
	pemData, err := ioutil.ReadFile(pathPublicKey) // Убедитесь, что вы загружаете публичный ключ
	if err != nil {
		return nil, fmt.Errorf("error reading public key file: %w", err)
	}
	block, _ := pem.Decode(pemData)
	if block == nil || block.Type != "PUBLIC KEY" {
		return nil, fmt.Errorf("failed to decode PEM block containing the public key")
	}

	publicKey, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("error parsing public key: %w", err)
	}

	ecdsaPublicKey, ok := publicKey.(*ecdsa.PublicKey)
	if !ok {
		return nil, fmt.Errorf("public key is not of type ECDSA")
	}

	return ecdsaPublicKey, nil
}

func ParseToken(tokenString string) (*ParsedToken, error) {
	token, err := jwt.Parse(tokenString, func(token *jwt.Token) (interface{}, error) {
		if _, ok := token.Method.(*jwt.SigningMethodECDSA); !ok {
			return nil, fmt.Errorf("unexpected signing method: %v", token.Header["alg"])
		}
		return LoadPublicKey("access")
	})
	if err != nil {
		return nil, err
	}
	claims, ok := token.Claims.(jwt.MapClaims)
	if ok != true {
		return nil, fmt.Errorf("Error in claims parsing")
	}
	return &ParsedToken{Claims: claims, Valid: token.Valid}, nil

}
