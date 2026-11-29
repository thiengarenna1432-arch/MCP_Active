package cloudserver

import "testing"

func TestImageProbeRouteDefaultsOff(t *testing.T) {
	t.Setenv(imageProbeEnabledEnv, "")
	t.Setenv(imageProbeUsersEnv, "user-a")
	enabled, users := imageProbeRouteConfigFromEnv()
	if enabled || len(users) != 1 {
		t.Fatalf("route config enabled=%v users=%v; want disabled with parsed allowlist", enabled, users)
	}
}

func TestImageProbeRouteRequiresExplicitFlagAndAllowlist(t *testing.T) {
	t.Setenv(imageProbeEnabledEnv, "1")
	t.Setenv(imageProbeUsersEnv, " , , ")
	enabled, users := imageProbeRouteConfigFromEnv()
	if enabled || len(users) != 0 {
		t.Fatalf("route config enabled=%v users=%v; empty allowlist must fail closed", enabled, users)
	}

	t.Setenv(imageProbeUsersEnv, "user-a, user-b,user-a")
	enabled, users = imageProbeRouteConfigFromEnv()
	if !enabled || len(users) != 2 {
		t.Fatalf("route config enabled=%v users=%v; want two allowlisted users", enabled, users)
	}
	if !imageProbeUserAllowed("user-b", users) || imageProbeUserAllowed("user-c", users) {
		t.Fatal("user allowlist did not enforce exact membership")
	}
}
