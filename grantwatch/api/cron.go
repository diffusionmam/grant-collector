package handler

import (
	"net/http"

	"grantwatch/core"
)

// Cron runs one monitoring pass over every source. It is called hourly by
// Vercel Cron (Pro) or the included GitHub Actions workflow (any plan).
func Cron(w http.ResponseWriter, r *http.Request) { core.CronHandler(w, r) }
