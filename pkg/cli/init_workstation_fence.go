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

package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/ai-on-gke/grain/pkg/model"
	"github.com/ai-on-gke/grain/pkg/orchestrator"
	"github.com/ai-on-gke/grain/pkg/ui"
)

func warnWorkstationContainerFence(ctx context.Context, out io.Writer, env workstationEnv, o workstationOptions) {
	if o.SandboxBackend != string(model.SandboxBackendContainer) || o.ContainerFence == orchestrator.ContainerFenceProxy {
		return
	}
	if o.ContainerFence == orchestrator.ContainerFenceOff {
		fmt.Fprint(out, formatWorkstationContainerFenceNotice(detectedWorkstationNFTPath(env), nil, o.ContainerFence))
		return
	}
	if env.ProbeNFT == nil {
		return
	}
	probeCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	probeErr := env.ProbeNFT(probeCtx)
	cancel()
	if probeErr != nil {
		fmt.Fprint(out, formatWorkstationContainerFenceNotice(detectedWorkstationNFTPath(env), probeErr, o.ContainerFence))
	}
}

func detectedWorkstationNFTPath(env workstationEnv) string {
	if env.NFTPath != nil {
		if p := strings.TrimSpace(env.NFTPath()); p != "" {
			return p
		}
	}
	if env.LookPath != nil {
		if p, err := env.LookPath("nft"); err == nil && strings.TrimSpace(p) != "" {
			return p
		}
	}
	return orchestrator.DefaultNFTPath
}

func formatWorkstationContainerFenceNotice(nftPath string, probeErr error, mode orchestrator.ContainerFenceMode) string {
	var b strings.Builder
	b.WriteString("\nWARNING: Container sandboxes are currently UNFENCED.\n")
	if mode == orchestrator.ContainerFenceOff {
		b.WriteString("Fencing was disabled with -container-sandbox-fence=off.\n")
	} else if probeErr != nil {
		fmt.Fprintf(&b, "Host nft probe failed: %v\n", probeErr)
	}
	b.WriteString("Because container sandboxes are unfenced, Grain will refuse external capability grants\n")
	b.WriteString("(gcp, host-script, environment, etc.) at dispatch.\n\n")
	b.WriteString("To enable container fencing, choose one of:\n")
	if orchestrator.ContainerFenceProxyAvailable {
		fmt.Fprintf(&b, "  1. Rootless fencing (zero root; HTTPS/API egress proxied; raw non-HTTP endpoints forwarded via ports):\n     Re-run with %s\n\n", orchestrator.ContainerFenceProxyFlag)
	} else {
		fmt.Fprintf(&b, "  1. Rootless fencing (once available): re-run with %s\n     (zero root; HTTPS/API egress proxied; raw non-HTTP endpoints forwarded via ports).\n\n", orchestrator.ContainerFenceProxyFlag)
	}
	b.WriteString("  2. Host nftables fencing (full L3/L4 fencing, one-time sudo):\n")
	for _, line := range strings.Split(orchestrator.NFTSudoersCommand(nftPath), "\n") {
		fmt.Fprintf(&b, "     %s\n", line)
	}
	return b.String()
}

func startWorkstationService(ctx context.Context, env workstationEnv) error {
	if _, err := env.LookPath("systemctl"); err != nil {
		return errors.New("no systemctl on PATH")
	}
	for _, args := range [][]string{
		{"--user", "daemon-reload"},
		{"--user", "enable", "--now", "grain.service"},
	} {
		c, cancel := context.WithTimeout(ctx, time.Minute)
		err := env.Run(c, "systemctl", args...)
		cancel()
		if err != nil {
			return fmt.Errorf("systemctl %s: %w", strings.Join(args, " "), err)
		}
	}
	return nil
}

// setWorkstationNetwork waits for the daemon at base to answer, then
// makes network its sandbox network default.
func setWorkstationNetwork(ctx context.Context, base, network string) error {
	ctx, cancel := context.WithTimeout(ctx, 90*time.Second)
	defer cancel()
	client := ui.NewHTTPClient(base)
	for {
		_, err := client.UpdateSettings(ctx, ui.UpdateSettingsRequest{NetworkAccess: &network})
		if err == nil {
			return nil
		}
		select {
		case <-ctx.Done():
			return err
		case <-time.After(2 * time.Second):
		}
	}
}
