package handler

import (
	"net/http"

	"grantwatch/core"
)

// Status reports source health; add ?diagnose=1 to test every source live
// from this deployment's region.
func Status(w http.ResponseWriter, r *http.Request) { core.StatusHandler(w, r) }
