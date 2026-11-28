package handler

import (
	"net/http"

	"grantwatch/core"
)

// Slack answers the /grants slash command.
func Slack(w http.ResponseWriter, r *http.Request) { core.SlackHandler(w, r) }
