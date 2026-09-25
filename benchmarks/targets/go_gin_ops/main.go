package main

import (
	"net/http"
	"os"

	"github.com/gin-gonic/gin"
	"go_gin_ops/handlers"
)

func HealthCheck(c *gin.Context) {
	c.JSON(http.StatusOK, gin.H{"status": "ok"})
}

func main() {
	r := gin.Default()
	r.GET("/health", HealthCheck)

	v1 := r.Group("/api/v1")
	v1.GET("/tickets/:ticket_id", handlers.AuthMiddleware, handlers.GetTicket)
	v1.POST("/diag/ping", handlers.AuthMiddleware, handlers.DiagPing)

	port := os.Getenv("PORT")
	if port == "" {
		port = "5000"
	}
	_ = r.Run("0.0.0.0:" + port)
}
