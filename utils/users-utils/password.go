package utils

import (
	models "my_go_project/registration/models"

	"golang.org/x/crypto/bcrypt"
)

func HashPassword(password string) (string, error) {
	bytes, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	if err != nil {
		return "", err
	}
	return string(bytes), nil
}

func CheckPassword(enteredPassword string, user models.User) bool {
	hashPassword := user.Password
	err := bcrypt.CompareHashAndPassword([]byte(hashPassword), []byte(enteredPassword))
	if err != nil {
		return false
	} else {
		return true
	}
}
