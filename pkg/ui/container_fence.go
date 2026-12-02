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

package ui

import "context"

// ContainerFenceRemediation describes how an operator can enable container
// sandbox fencing when it is currently inactive.
type ContainerFenceRemediation struct {
	ProxyModeAvailable bool   `json:"proxyModeAvailable"`
	ProxyFlag          string `json:"proxyFlag,omitempty"`
	NFTSudoersCommand  string `json:"nftSudoersCommand,omitempty"`
}

// ContainerFenceStatus reports the container backend's fencing state on
// GET /api/settings and GET /api/sandboxes. Deliberately its own
// presentation DTO rather than orchestrator.ContainerFenceStatus because
// pkg/ui does not import pkg/orchestrator; daemon.SandboxHealthAdapter
// converts one into the other field for field.
type ContainerFenceStatus struct {
	Backend     string                     `json:"backend"`
	Mode        string                     `json:"mode"`
	Active      bool                       `json:"active"`
	Mechanism   string                     `json:"mechanism"`
	Reason      string                     `json:"reason,omitempty"`
	Remediation *ContainerFenceRemediation `json:"remediation,omitempty"`
}

func (c *Client) containerFenceStatus(ctx context.Context) *ContainerFenceStatus {
	if c.Config.ContainerFence != nil {
		return c.Config.ContainerFence(ctx)
	}
	if reporter, ok := c.Config.Sandboxes.(interface {
		ContainerFence(context.Context) *ContainerFenceStatus
	}); ok {
		return reporter.ContainerFence(ctx)
	}
	return nil
}
