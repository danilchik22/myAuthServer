package grpcserver

import (
	"context"
	"fmt"
	"log"
	pb "my_go_project/proto/gen"
	regUtils "my_go_project/registration/utils"
	sl "my_go_project/utils/logger"
	jwtUtils "my_go_project/utils/users-utils"
	"net"
	"os"
	"os/signal"
	"syscall"

	"google.golang.org/grpc"
)

type AuthServer struct {
	pb.UnimplementedAuthServiceServer
}

func (s *AuthServer) ValidateToken(ctx context.Context, req *pb.RequestToken) (*pb.ResponseToken, error) {
	if in_black_list := regUtils.СheckTokenInBlackList(req.Token); in_black_list {
		return &pb.ResponseToken{
			Token:    req.Token,
			Valid:    false,
			Error:    "Token is expired already",
			Roles:    []string{},
			Username: "",
		}, fmt.Errorf("token is expired already")
	}
	parsedToken, err := jwtUtils.ParseToken(req.Token)
	if err != nil && err.Error() != "Token is expired" {
		logger := sl.GetLogger()
		logger.Error(
			"Failed to parse token",
			"error", err,
		)
	}

	if err != nil && err.Error() != "Token is expired" {
		return &pb.ResponseToken{
			Token:    req.Token,
			Valid:    false,
			Error:    "Error in parsing token",
			Roles:    []string{},
			Username: "",
		}, fmt.Errorf("error in parsing token")
	}
	if err != nil && err.Error() == "Token is expired" {
		return &pb.ResponseToken{
			Token:       req.Token,
			Valid:       false,
			Error:       "Token is expired",
			Roles:       []string{},
			Username:    "",
			NeedRefresh: true,
		}, nil
	}
	return &pb.ResponseToken{
		Token:       req.Token,
		Valid:       parsedToken.Valid,
		Error:       "",
		Roles:       []string{},
		Username:    parsedToken.Claims["username"].(string),
		NeedRefresh: false,
	}, nil

}

func RunGrpcServer() error {
	lis, err := net.Listen("tcp", ":50051")
	if err != nil {
		return fmt.Errorf("error in listening port 50051")
	}
	s := grpc.NewServer()
	pb.RegisterAuthServiceServer(s, &AuthServer{})

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, os.Interrupt, syscall.SIGTERM)

	go func() {
		<-stop
		log.Println("Finishing grpc server...")
		s.GracefulStop()
	}()

	log.Println("Server started on port 50051")
	return s.Serve(lis)
}
