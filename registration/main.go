package main

import (
	"context"
	"log"
	grpcServer "my_go_project/grpcServer"
	middleware "my_go_project/middleware"
	entity "my_go_project/registration/entity"
	models "my_go_project/registration/models"
	views "my_go_project/registration/views"
	database "my_go_project/storage"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/gin-gonic/gin"
	_ "github.com/lib/pq"
)

var (
	UserService     entity.UsersService   = entity.New()
	UsersController views.UsersController = views.New(UserService)
)

func main() {
	db := database.GetDb()
	db.AutoMigrate(&models.User{})
	router := gin.Default()
	router.Use(middleware.LoggerMiddleware())
	router.POST("/login", views.UserLogin)
	router.POST("/refresh", views.Refresh)
	router.POST("/new_user", func(ctx *gin.Context) {
		UsersController.CreateNewUser(ctx)
	})

		srv := &http.Server{
		Addr:    ":8080",
		Handler: router,
	}

	go func() {
		if err := grpcServer.RunGrpcServer(); err != nil {
			log.Printf("gRPC server error: %v", err)
		}
	}()

	go func() {
		log.Printf("HTTP server started on %s", srv.Addr)
		if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Fatalf("HTTP server failed: %v", err)
		}
	}()

	quit := make(chan os.Signal, 1)
	signal.Notify(quit, os.Interrupt, syscall.SIGTERM)
	<-quit
	log.Println("Shutting down servers...")

	// Graceful shutdown HTTP сервера
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := srv.Shutdown(ctx); err != nil {
		log.Printf("HTTP server shutdown error: %v", err)
	}

	log.Println("Servers stopped successfully")

}
