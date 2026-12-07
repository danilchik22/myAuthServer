package views

import (
	"my_go_project/registration/entity"
	models "my_go_project/registration/models"
	"net/http"

	"github.com/gin-gonic/gin"
)

func Ping(c *gin.Context) {
	c.JSON(http.StatusOK, gin.H{
		"message": "pong",
	})
}

type UsersController interface {
	GetAllUsers() []models.User
	CreateNewUser(ctx *gin.Context)
	Logout(ctx *gin.Context)
}
type controller struct {
	service entity.UsersService
}

func (c *controller) CreateNewUser(ctx *gin.Context) {
	var user models.User
	if err := ctx.ShouldBindJSON(&user); err != nil {
		ctx.JSON(http.StatusBadRequest, gin.H{
			"error": "Invalid request format: " + err.Error(),
		})
		return
	}

	if user.Username == "" {
		ctx.JSON(http.StatusBadRequest, gin.H{
			"error": "Username is required",
		})
		return
	}

	if user.Password == "" {
		ctx.JSON(http.StatusBadRequest, gin.H{
			"error": "Password is required",
		})
		return
	}

	createdUser := c.service.AddUser(user)

	ctx.JSON(http.StatusCreated, gin.H{
		"message": "User created successfully",
		"user_id": createdUser.Id,
	})
}

func (c *controller) GetAllUsers() []models.User {
	return c.service.GetUsers()
}

func New(service entity.UsersService) UsersController {
	return &controller{service: service}
}

func (c *controller) Logout(ctx *gin.Context) {
	tokenString := ctx.GetHeader("Authorization")
	successful := c.service.Logout(tokenString)
	if successful == false {
		ctx.JSON(http.StatusNotFound, gin.H{
			"message": "logout is unseccessful",
		})
		return
	}
	ctx.JSON(http.StatusOK, gin.H{
		"message": "logout is succecful",
	})
	return

}
