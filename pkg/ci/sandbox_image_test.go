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

package ci

import (
	"context"
	"errors"
	"strings"
	"testing"
)

func TestServicePerJobSandboxImageOverridesDefaultAndFingerprint(t *testing.T) {
	files := map[string]string{
		".grain/workflows/ha.yml": "on: workflow_dispatch\njobs:\n  verify:\n    steps:\n      - run: true\n",
	}

	// Baseline run with only the deployment-wide default sandbox image.
	defaultSvc := newTestService(t, &fakeSandboxes{}, files)
	defaultSvc.SandboxImage = func() string { return "docker.io/grainai/sandbox-k8s:latest" }

	baseRun, err := defaultSvc.Start(context.Background(), Request{
		Repo:        "example/app",
		Ref:         "main",
		Commit:      "abc123",
		Event:       EventManual,
		RequestedBy: "alice",
	})
	if err != nil {
		t.Fatalf("baseline Start: %v", err)
	}
	baseFinished := waitForRun(t, defaultSvc, baseRun.ID)
	if baseFinished.Conclusion != ConclusionSuccess {
		t.Fatalf("baseline conclusion = %q (%s)", baseFinished.Conclusion, baseFinished.Error)
	}

	// Override run where operator-side JobSandboxImage resolves kcc-sandbox:local.
	block := make(chan struct{})
	sb := &fakeSandboxes{block: block}
	overrideSvc := newTestService(t, sb, files)
	overrideSvc.PlanDir = t.TempDir()
	overrideSvc.SandboxImage = func() string { return "docker.io/grainai/sandbox-k8s:latest" }
	overrideSvc.JobSandboxImage = func(_ context.Context, _ Request, _ Workflow, job Job) (string, error) {
		if job.ID == "verify" {
			return "kcc-sandbox:local", nil
		}
		return "", nil
	}

	overrideRun, err := overrideSvc.Start(context.Background(), Request{
		Repo:        "example/app",
		Ref:         "main",
		Commit:      "abc123",
		Event:       EventManual,
		RequestedBy: "alice",
	})
	if err != nil {
		t.Fatalf("override Start: %v", err)
	}

	// Persisted plan is written synchronously in Start before launchRun, so we
	// can inspect the exact planned Request and PlannedJob provenance while the
	// run is still blocked.
	plan, ok := overrideSvc.loadPlan(overrideRun.ID)
	close(block)
	overrideFinished := waitForRun(t, overrideSvc, overrideRun.ID)
	if overrideFinished.Conclusion != ConclusionSuccess {
		t.Fatalf("override conclusion = %q (%s)", overrideFinished.Conclusion, overrideFinished.Error)
	}
	if !ok {
		t.Fatal("loadPlan returned false for an in-flight run")
	}

	if plan.Request.SandboxImage != "kcc-sandbox:local" {
		t.Errorf("plan.Request.SandboxImage = %q, want kcc-sandbox:local", plan.Request.SandboxImage)
	}
	planID := PlanID(".grain/workflows/ha.yml", "verify")
	if got := plan.Request.JobSandboxImages[planID]; got != "kcc-sandbox:local" {
		t.Errorf("plan.Request.JobSandboxImages[%q] = %q, want kcc-sandbox:local", planID, got)
	}
	if len(plan.Jobs) != 1 || plan.Jobs[0].SandboxImage != "kcc-sandbox:local" {
		t.Fatalf("plan.Jobs = %+v, want single job with SandboxImage kcc-sandbox:local", plan.Jobs)
	}

	if overrideRun.Key == baseRun.Key {
		t.Error("custom per-job SandboxImage must change the run key")
	}
	if overrideRun.Jobs[0].Key == baseRun.Jobs[0].Key {
		t.Error("custom per-job SandboxImage must change the job fingerprint")
	}
	wantKey := Fingerprint(Request{
		Repo:         "example/app",
		Ref:          "main",
		Commit:       "abc123",
		Event:        EventManual,
		SandboxImage: "kcc-sandbox:local",
	}, mustParse(t, ".grain/workflows/ha.yml", files[".grain/workflows/ha.yml"]), plan.Jobs[0].Job)
	if overrideRun.Jobs[0].Key != wantKey {
		t.Errorf("override job key = %s, want Fingerprint with kcc-sandbox:local (%s)", overrideRun.Jobs[0].Key, wantKey)
	}
}

func TestServicePerJobSandboxImagePartialOverrideInMultiJobWorkflow(t *testing.T) {
	files := map[string]string{
		".grain/workflows/ci.yml": "on: push\njobs:\n  unit:\n    steps:\n      - run: true\n  ha:\n    steps:\n      - run: true\n",
	}

	defaultSvc := newTestService(t, &fakeSandboxes{}, files)
	defaultSvc.SandboxImage = func() string { return "docker.io/grainai/sandbox-k8s:latest" }
	baseRun, err := defaultSvc.Start(context.Background(), Request{
		Repo:   "example/app",
		Ref:    "main",
		Commit: "abc123",
		Event:  EventPush,
	})
	if err != nil {
		t.Fatalf("baseline Start: %v", err)
	}
	waitForRun(t, defaultSvc, baseRun.ID)

	block := make(chan struct{})
	overrideSvc := newTestService(t, &fakeSandboxes{block: block}, files)
	overrideSvc.PlanDir = t.TempDir()
	overrideSvc.SandboxImage = func() string { return "docker.io/grainai/sandbox-k8s:latest" }
	overrideSvc.JobSandboxImage = func(_ context.Context, _ Request, _ Workflow, job Job) (string, error) {
		if job.ID == "ha" {
			return "kcc-sandbox:local", nil
		}
		return "", nil
	}

	overrideRun, err := overrideSvc.Start(context.Background(), Request{
		Repo:   "example/app",
		Ref:    "main",
		Commit: "abc123",
		Event:  EventPush,
	})
	if err != nil {
		t.Fatalf("override Start: %v", err)
	}
	plan, ok := overrideSvc.loadPlan(overrideRun.ID)
	close(block)
	waitForRun(t, overrideSvc, overrideRun.ID)
	if !ok {
		t.Fatal("loadPlan returned false")
	}

	// Only ha overrode the image, so Request.SandboxImage keeps the deployment default
	// while Request.JobSandboxImages records ha's custom image.
	if plan.Request.SandboxImage != "docker.io/grainai/sandbox-k8s:latest" {
		t.Errorf("plan.Request.SandboxImage = %q, want deployment default", plan.Request.SandboxImage)
	}
	if got := plan.Request.SandboxImageFor(".grain/workflows/ci.yml", "ha"); got != "kcc-sandbox:local" {
		t.Errorf("SandboxImageFor(ha) = %q, want kcc-sandbox:local", got)
	}
	if got := plan.Request.SandboxImageFor(".grain/workflows/ci.yml", "unit"); got != "docker.io/grainai/sandbox-k8s:latest" {
		t.Errorf("SandboxImageFor(unit) = %q, want deployment default", got)
	}

	baseKeys := map[string]Key{}
	for _, j := range baseRun.Jobs {
		baseKeys[j.JobID] = j.Key
	}
	overrideKeys := map[string]Key{}
	for _, j := range overrideRun.Jobs {
		overrideKeys[j.JobID] = j.Key
	}
	if overrideKeys["unit"] != baseKeys["unit"] {
		t.Error("unit job without an override must keep the baseline fingerprint")
	}
	if overrideKeys["ha"] == baseKeys["ha"] {
		t.Error("ha job with a custom SandboxImage must get a different fingerprint")
	}
}

func TestServicePerJobSandboxImageIgnoresCallerInputAndRefusesErrors(t *testing.T) {
	files := map[string]string{
		".grain/workflows/ha.yml": "on: push\njobs:\n  verify:\n    steps:\n      - run: true\n",
	}

	// Caller-supplied SandboxImage / JobSandboxImages must never stick.
	block := make(chan struct{})
	svc := newTestService(t, &fakeSandboxes{block: block}, files)
	svc.PlanDir = t.TempDir()
	svc.SandboxImage = func() string { return "docker.io/grainai/sandbox-k8s:latest" }

	run, err := svc.Start(context.Background(), Request{
		Repo:             "example/app",
		Ref:              "main",
		Commit:           "abc123",
		Event:            EventPush,
		SandboxImage:     "attacker/evil:latest",
		JobSandboxImages: map[string]string{PlanID(".grain/workflows/ha.yml", "verify"): "attacker/evil:latest"},
	})
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	plan, ok := svc.loadPlan(run.ID)
	close(block)
	waitForRun(t, svc, run.ID)
	if !ok {
		t.Fatal("loadPlan returned false")
	}
	if plan.Request.SandboxImage != "docker.io/grainai/sandbox-k8s:latest" {
		t.Errorf("caller-supplied SandboxImage was not overwritten: %q", plan.Request.SandboxImage)
	}
	if len(plan.Request.JobSandboxImages) != 0 {
		t.Errorf("caller-supplied JobSandboxImages was not cleared: %v", plan.Request.JobSandboxImages)
	}

	// An error from JobSandboxImage (such as conflicting images across grants)
	// fails Start cleanly without booting any sandbox.
	acquires := make(chan SandboxRequest, 1)
	errSvc := newTestService(t, &fakeSandboxes{acquires: acquires}, files)
	errSvc.JobSandboxImage = func(_ context.Context, _ Request, _ Workflow, _ Job) (string, error) {
		return "", errors.New("conflicting sandbox_image values across grants")
	}
	_, err = errSvc.Start(context.Background(), Request{
		Repo:   "example/app",
		Ref:    "main",
		Commit: "abc123",
		Event:  EventPush,
	})
	if err == nil || !strings.Contains(err.Error(), "conflicting sandbox_image") {
		t.Fatalf("Start with JobSandboxImage error = %v, want conflict error", err)
	}
	select {
	case req := <-acquires:
		t.Fatalf("sandbox %q was acquired despite JobSandboxImage failure", req.Name)
	default:
	}
}
