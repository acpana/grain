// Copyright 2026 Google LLC
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package ui_test

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"github.com/ai-on-gke/grain/pkg/ui"
)

type fenceReportingSandboxes struct {
	fakeSandboxHealth
	fence *ui.ContainerFenceStatus
}

func (f fenceReportingSandboxes) ContainerFence(context.Context) *ui.ContainerFenceStatus {
	return f.fence
}

func TestSettingsAndSandboxesReportContainerFenceStatus(t *testing.T) {
	t.Parallel()

	t.Run("unfenced container backend", func(t *testing.T) {
		t.Parallel()
		srv, client := testServer(t)
		want := &ui.ContainerFenceStatus{
			Backend:   "container",
			Mode:      "auto",
			Active:    false,
			Mechanism: "none",
			Reason:    "this deployment's sandbox containers are unfenced because grain cannot run nft on its host",
			Remediation: &ui.ContainerFenceRemediation{
				ProxyModeAvailable: false,
				ProxyFlag:          "-container-sandbox-fence=proxy",
				NFTSudoersCommand: strings.Join([]string{
					"sudo apt-get install -y nftables",
					`printf '%s ALL=(root) NOPASSWD: /usr/sbin/nft\n' "$USER" | sudo tee /etc/sudoers.d/grain-workstation-nft >/dev/null`,
					"sudo chmod 0440 /etc/sudoers.d/grain-workstation-nft",
					"systemctl --user restart grain",
				}, "\n"),
			},
		}
		client.Config.Sandboxes = fenceReportingSandboxes{fence: want}

		// Before Settings has ever been saved (cfg == nil), GET /api/settings
		// must already report containerFence so a fresh workstation sees it.
		for _, label := range []string{"unconfigured", "configured"} {
			if label == "configured" {
				if rec := do(t, srv, http.MethodPut, "/api/settings", `{"pollInterval":"15s","githubHost":"github.com"}`); rec.Code != http.StatusOK {
					t.Fatalf("PUT /api/settings: %d %s", rec.Code, rec.Body.String())
				}
			}
			rec := do(t, srv, http.MethodGet, "/api/settings", "")
			if rec.Code != http.StatusOK {
				t.Fatalf("%s GET /api/settings: %d %s", label, rec.Code, rec.Body.String())
			}
			got := decode[ui.Settings](t, rec)
			if got.ContainerFence == nil {
				t.Fatalf("%s GET /api/settings: containerFence = nil, want %+v", label, want)
			}
			assertContainerFenceEqual(t, label+" GET /api/settings", got.ContainerFence, want)
		}

		// GET /api/sandboxes must report the same containerFence object.
		sbRec := do(t, srv, http.MethodGet, "/api/sandboxes", "")
		if sbRec.Code != http.StatusOK {
			t.Fatalf("GET /api/sandboxes: %d %s", sbRec.Code, sbRec.Body.String())
		}
		sbGot := decode[ui.SandboxHealthResponse](t, sbRec)
		if !sbGot.Enabled {
			t.Fatalf("GET /api/sandboxes enabled = false, want true")
		}
		if sbGot.ContainerFence == nil {
			t.Fatalf("GET /api/sandboxes: containerFence = nil, want %+v", want)
		}
		assertContainerFenceEqual(t, "GET /api/sandboxes", sbGot.ContainerFence, want)
	})

	t.Run("fenced container backend", func(t *testing.T) {
		t.Parallel()
		srv, client := testServer(t)
		want := &ui.ContainerFenceStatus{
			Backend:   "container",
			Mode:      "auto",
			Active:    true,
			Mechanism: "nft",
		}
		client.Config.ContainerFence = func(context.Context) *ui.ContainerFenceStatus { return want }

		settingsRec := do(t, srv, http.MethodGet, "/api/settings", "")
		if settingsRec.Code != http.StatusOK {
			t.Fatalf("GET /api/settings: %d %s", settingsRec.Code, settingsRec.Body.String())
		}
		settingsGot := decode[ui.Settings](t, settingsRec)
		if settingsGot.ContainerFence == nil {
			t.Fatalf("GET /api/settings: containerFence = nil, want %+v", want)
		}
		assertContainerFenceEqual(t, "GET /api/settings", settingsGot.ContainerFence, want)

		// Even when Config.Sandboxes is nil (early Enabled:false path),
		// Config.ContainerFence still surfaces on GET /api/sandboxes.
		sbRec := do(t, srv, http.MethodGet, "/api/sandboxes", "")
		if sbRec.Code != http.StatusOK {
			t.Fatalf("GET /api/sandboxes: %d %s", sbRec.Code, sbRec.Body.String())
		}
		sbGot := decode[ui.SandboxHealthResponse](t, sbRec)
		if sbGot.ContainerFence == nil {
			t.Fatalf("GET /api/sandboxes: containerFence = nil, want %+v", want)
		}
		assertContainerFenceEqual(t, "GET /api/sandboxes", sbGot.ContainerFence, want)
	})

	t.Run("omitted on non-container backend", func(t *testing.T) {
		t.Parallel()
		srv, client := testServer(t)
		client.Config.Sandboxes = fakeSandboxHealth{}

		for _, path := range []string{"/api/settings", "/api/sandboxes"} {
			rec := do(t, srv, http.MethodGet, path, "")
			if rec.Code != http.StatusOK {
				t.Fatalf("GET %s: %d %s", path, rec.Code, rec.Body.String())
			}
			if strings.Contains(rec.Body.String(), `"containerFence"`) {
				t.Errorf("GET %s included containerFence on non-container backend: %s", path, rec.Body.String())
			}
		}
	})
}

func assertContainerFenceEqual(t *testing.T, label string, got, want *ui.ContainerFenceStatus) {
	t.Helper()
	if got.Backend != want.Backend || got.Mode != want.Mode || got.Active != want.Active || got.Mechanism != want.Mechanism || got.Reason != want.Reason {
		t.Errorf("%s: containerFence = %+v, want %+v", label, got, want)
	}
	if (got.Remediation == nil) != (want.Remediation == nil) {
		t.Errorf("%s: remediation = %+v, want %+v", label, got.Remediation, want.Remediation)
		return
	}
	if got.Remediation != nil && *got.Remediation != *want.Remediation {
		t.Errorf("%s: remediation = %+v, want %+v", label, *got.Remediation, *want.Remediation)
	}
}
