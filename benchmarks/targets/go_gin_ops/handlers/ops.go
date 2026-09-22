package handlers

import (
	"net/http"

	"github.com/gin-gonic/gin"
	"go_gin_ops/services"
)

var apiTokens = map[string]string{
	"token-alice": "alice",
	"token-bob":   "bob",
}

func AuthMiddleware(c *gin.Context) {
	token := c.GetHeader("X-Auth-Token")
	user, ok := apiTokens[token]
	if !ok {
		c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": "unauthorized"})
		return
	}
	c.Set("current_user", user)
	c.Next()
}

func GetTicket(c *gin.Context) {
	ticketID := c.Param("ticket_id")
	ticket, ok := services.FetchTicketByID(ticketID)
	if !ok {
		c.JSON(http.StatusNotFound, gin.H{"error": "ticket not found"})
		return
	}
	c.JSON(http.StatusOK, gin.H{"ticket": ticket})
}

func DiagPing(c *gin.Context) {
	var body struct {
		Host string `json:"host"`
	}
	if err := c.ShouldBindJSON(&body); err != nil || body.Host == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "host required"})
		return
	}
	output, err := services.RunHostCheck(body.Host)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error(), "output": output})
		return
	}
	c.JSON(http.StatusOK, gin.H{"output": output})
}
