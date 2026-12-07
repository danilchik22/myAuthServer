package entity

import (
	"errors"
	"fmt"
	models "my_go_project/registration/models"
	regUtils "my_go_project/registration/utils"
	db "my_go_project/storage"
	sl "my_go_project/utils/logger"
	usUtils "my_go_project/utils/users-utils"
	"strings"

	"gorm.io/gorm"
)

type UsersService interface {
	AddUser(models.User) models.User
	GetUsers() []models.User
	GetOneUserByUsername(username string) (*models.User, error)
	Logout(tockenString string) bool
}

type usersService struct {
	users []models.User
}

func New() UsersService {
	return &usersService{}
}

func (u *usersService) AddUser(newUser models.User) models.User {
	hashedPassword, err := usUtils.HashPassword(newUser.Password)
	logger := sl.GetLogger()
	if err != nil {
		logger.Error("Ошибка в хэшировании пароля", sl.Err(err))
	}
	newUser.Password = hashedPassword
	u.users = append(u.users, newUser)
	db := db.GetDb()

	db.Create(&newUser)
	return newUser
}

func (u *usersService) GetUsers() []models.User {
	db := db.GetDb()
	users := u.users
	db.Find(&users)
	return users
}

func (u *usersService) GetOneUserByUsername(username string) (*models.User, error) {
	db := db.GetDb()
	user := models.User{}
	if err := db.Where("username = ?", username).First(&user).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, fmt.Errorf("user not found")
		} else {
			return nil, err
		}
	} else {
		return &user, nil
	}
}

func (u *usersService) Logout(tokenString string) bool {
	logger := sl.GetLogger()
	tokenString = strings.TrimPrefix(tokenString, "Bearer ")
	successful := regUtils.SetTokenInBlackList(tokenString)
	if successful != true {
		logger.Error("Error in deleting redis key")
		return false
	}
	return true
}
