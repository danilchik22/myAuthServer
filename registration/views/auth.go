package views

import (
	"fmt"
	"my_go_project/registration/entity"
	sl "my_go_project/utils/logger"
	usUtils "my_go_project/utils/users-utils"
	utils "my_go_project/utils/users-utils"
	"net/http"

	"github.com/dgrijalva/jwt-go"
	"github.com/gin-gonic/gin"
)

func UserLogin(ctx *gin.Context) {
	logger := sl.GetLogger()
	var loginData struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := ctx.ShouldBindJSON(&loginData); err != nil {
		ctx.JSON(http.StatusBadRequest, gin.H{
			"error": "Invalid request format",
		})
		return
	}
	userService := entity.New()
	username := loginData.Username
	password := loginData.Password
	if username == "" {
		ctx.JSON(http.StatusBadRequest, gin.H{
			"error": "username was missed",
		})
		return
	}
	if password == "" {
		ctx.JSON(http.StatusBadRequest, gin.H{
			"error": "password was missed",
		})
		return
	}
	user, err := userService.GetOneUserByUsername(username)
	if err != nil {
		logger.Error("Login: user not found")
		ctx.JSON(http.StatusNotFound, gin.H{
			"error": "Invalid credentials",
		})
		return
	}
	is_right := utils.CheckPassword(password, *user)
	if is_right {
		access_token, err := utils.CreateAccessToken(username)
		if err != nil {
			logger.Error("Login: user not found", "error", err.Error())
			ctx.JSON(http.StatusForbidden, gin.H{
				"error": "Invalid credentials",
			})
			return
		}
		refresh_token, err := utils.CreateRefreshToken(username)
		if err != nil {
			logger.Error("Login: user not found", "error", err.Error())
			ctx.JSON(http.StatusInternalServerError, gin.H{
				"error": err,
			})
			return
		}
		ctx.JSON(http.StatusOK, gin.H{
			"access_token":  access_token,
			"refresh_token": refresh_token,
		})
		return
	} else {
		ctx.JSON(http.StatusForbidden, gin.H{
			"error": "password is not correct",
		})
		return
	}

}

func Refresh(ctx *gin.Context) {
	var refreshData struct {
		RefreshToken string `json:"refresh_token"`
	}
	if err := ctx.ShouldBindJSON(&refreshData); err != nil {
		ctx.JSON(http.StatusBadRequest, gin.H{
			"error": "bad request format",
		})
		return
	}
	token, err := jwt.Parse(refreshData.RefreshToken, func(token *jwt.Token) (interface{}, error) {
		if _, ok := token.Method.(*jwt.SigningMethodECDSA); !ok {
			return nil, fmt.Errorf("method JWT not allowed: %v", token.Header["alg"])
		}
		publicKey, err := usUtils.LoadPublicKey("refresh")
		if err != nil {
			return "", err
		}
		return publicKey, nil
	})
	if err != nil || !token.Valid {
		ctx.JSON(http.StatusUnauthorized, gin.H{
			"error": "Refresh token is not valid",
		})
		ctx.Abort()
		return
	} else {
		claims, ok := token.Claims.(jwt.MapClaims)
		if ok != true {
			errorMessage := fmt.Sprintf("Error in claims parsing")
			logger := sl.GetLogger()
			logger.Error(errorMessage)
			ctx.JSON(http.StatusInternalServerError, gin.H{
				"error": errorMessage,
			})
			return
		}
		access_token, err := utils.CreateAccessToken(claims["username"].(string))
		if err != nil {
			ctx.JSON(http.StatusInternalServerError, gin.H{
				"error": err,
			})
			return
		}
		refresh_token, err := utils.CreateRefreshToken(claims["username"].(string))
		if err != nil {
			ctx.JSON(http.StatusInternalServerError, gin.H{
				"error": err,
			})
			return
		}
		ctx.JSON(http.StatusInternalServerError, gin.H{
			"access_token":  access_token,
			"refresh_token": refresh_token,
		})
		return
	}
}
