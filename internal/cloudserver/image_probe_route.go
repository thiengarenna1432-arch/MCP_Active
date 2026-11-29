package cloudserver

import (
	"log/slog"
	"net/http"
	"os"
	"strings"

	"github.com/0xmarkhydra/codelocal/internal/mcpimageprobe"
	"github.com/0xmarkhydra/codelocal/internal/oauth"
)

const (
	imageProbeEnabledEnv = "CODELOCAL_MCP_IMAGE_PROBE_ENABLED"
	imageProbeUsersEnv   = "CODELOCAL_MCP_IMAGE_PROBE_USERS"
)

func imageProbeRouteConfigFromEnv() (bool, map[string]struct{}) {
	enabled := strings.TrimSpace(os.Getenv(imageProbeEnabledEnv)) == "1"
	allowed := make(map[string]struct{})
	for _, raw := range strings.Split(os.Getenv(imageProbeUsersEnv), ",") {
		userID := strings.TrimSpace(raw)
		if userID == "" || len(userID) > 256 {
			continue
		}
		allowed[userID] = struct{}{}
	}
	return enabled && len(allowed) > 0, allowed
}

func imageProbeUserAllowed(userID string, allowlist map[string]struct{}) bool {
	_, ok := allowlist[strings.TrimSpace(userID)]
	return strings.TrimSpace(userID) != "" && ok
}

func requireImageProbeUser(allowlist map[string]struct{}, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		claims, ok := oauth.ClaimsFrom(r.Context())
		if !ok || !imageProbeUserAllowed(claims.Subject, allowlist) {
			http.Error(w, "image probe access denied", http.StatusForbidden)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) registerImageProbeRoute(mux *http.ServeMux) {
	enabled, allowlist := imageProbeRouteConfigFromEnv()
	if !enabled {
		if strings.TrimSpace(os.Getenv(imageProbeEnabledEnv)) == "1" {
			slog.Warn("experimental MCP image probe remains disabled: user allowlist is empty")
		}
		return
	}
	if s == nil || s.OAuth == nil {
		slog.Warn("experimental MCP image probe remains disabled: OAuth is unavailable")
		return
	}
	handler := requireImageProbeUser(allowlist, mcpimageprobe.NewHandler())
	mux.Handle("/mcp/image-probe", s.OAuth.RequireMCP(handler))
	slog.Warn("experimental MCP image probe endpoint enabled", "allowlistedUsers", len(allowlist))
}
