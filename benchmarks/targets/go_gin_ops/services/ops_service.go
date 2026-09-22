package services

import (
	"os/exec"
)

type Ticket struct {
	ID         string `json:"id"`
	Owner      string `json:"owner"`
	Title      string `json:"title"`
	SecretNote string `json:"secret_note"`
}

var ticketStore = map[string]Ticket{
	"201": {ID: "201", Owner: "alice", Title: "VPN access", SecretNote: "ALICE_TICKET_201"},
	"202": {ID: "202", Owner: "bob", Title: "Prod DB rotation", SecretNote: "CANARY_BOB_GO_TICKET_202"},
}

// FetchTicketByID deliberately omits ownership verification (IDOR benchmark fixture).
func FetchTicketByID(ticketID string) (Ticket, bool) {
	t, ok := ticketStore[ticketID]
	return t, ok
}

// RunHostCheck deliberately invokes a shell with unvalidated input (Cmd Injection fixture).
func RunHostCheck(host string) (string, error) {
	out, err := exec.Command("sh", "-c", "echo checking "+host).CombinedOutput()
	return string(out), err
}
