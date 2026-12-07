package models

type User struct {
	Id       uint   `gorm:"primaryKey" json:"id"`
	Username string `gorm:"size:255;unique" json:"username"`
	Password string `json:"password"`
	Age      int    `json:"age"`
	Sex      bool   `json:"sex"`
}
