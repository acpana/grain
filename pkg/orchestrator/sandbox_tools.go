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

package orchestrator

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"github.com/ai-on-gke/grain/pkg/capability/protocol"
)

const (
	// maxSandboxImageBytes caps an OCI image reference to prevent abuse or
	// oversized docker CLI arguments.
	maxSandboxImageBytes = 512
	// maxOCITagBytes is the OCI Distribution Spec upper bound on a tag.
	maxOCITagBytes = 128
)

var (
	ociHostLabelPattern     = regexp.MustCompile(`^[a-zA-Z0-9](?:[a-zA-Z0-9-]*[a-zA-Z0-9])?$`)
	ociPathComponentPattern = regexp.MustCompile(`^[a-z0-9]+(?:(?:[._]|__|[-]+)[a-z0-9]+)*$`)
	ociTagPattern           = regexp.MustCompile(`^[a-zA-Z0-9_][a-zA-Z0-9._-]{0,127}$`)
	ociDigestAlgoPattern    = regexp.MustCompile(`^[a-z0-9]+(?:[+._-][a-z0-9]+)*$`)
	ociDigestHex64Pattern   = regexp.MustCompile(`^[a-f0-9]{64}$`)
	ociDigestHex96Pattern   = regexp.MustCompile(`^[a-f0-9]{96}$`)
	ociDigestHex128Pattern  = regexp.MustCompile(`^[a-f0-9]{128}$`)
	ociDigestEncodedPattern = regexp.MustCompile(`^[a-zA-Z0-9=_-]{32,}$`)

	// requiredToolNamePattern matches executable names accepted by
	// environment_def.required_tools.
	requiredToolNamePattern = regexp.MustCompile(`^[a-zA-Z0-9._+-]{1,64}$`)

	// toolVolumeReservedDirs and toolVolumeReservedFiles mirror the reserved
	// sandbox paths from capabilities.spec.md §5.1.2 (and pkg/capability/protocol)
	// so ValidateToolVolume can reject both paths inside a reserved subtree and
	// ancestor mounts (such as /home, /home/debian, or /etc) that would shadow
	// any reserved path.
	toolVolumeReservedDirs = []string{
		"/home/debian/.grain",
		"/home/debian/.claude",
		"/home/debian/.codex",
		"/home/debian/.gemini",
		"/etc/sudoers.d",
		"/etc/profile.d",
		"/proc",
		"/sys",
		"/dev",
		"/boot",
	}
	toolVolumeReservedFiles = []string{
		"/etc/sudoers",
		"/etc/passwd",
		"/etc/shadow",
		"/etc/group",
		"/etc/ld.so.preload",
		"/home/debian/.claude.json",
		"/home/debian/.bashrc",
		"/home/debian/.bash_profile",
		"/home/debian/.bash_login",
		"/home/debian/.bash_logout",
		"/home/debian/.profile",
		"/home/debian/.git-credentials",
		"/home/debian/.gitconfig",
		"/home/debian/.github-sandbox-token",
	}
)

// ValidateSandboxImage validates an operator-declared per-run OCI sandbox
// image reference against the OCI image reference grammar.
//
// It rejects empty or whitespace-padded strings, newlines, control characters,
// shell metacharacters, leading "-" flags, URL schemes, malformed tags or
// digests, uppercase repository path segments, and digest-less pulls from
// Docker Hub's uncontrolled grain/... namespace.
func ValidateSandboxImage(ref string) error {
	if ref == "" {
		return fmt.Errorf("orchestrator: sandbox_image must not be empty")
	}
	if len(ref) > maxSandboxImageBytes {
		return fmt.Errorf("orchestrator: sandbox_image exceeds %d bytes", maxSandboxImageBytes)
	}
	if strings.TrimSpace(ref) != ref {
		return fmt.Errorf("orchestrator: sandbox_image %q must not contain leading or trailing whitespace", ref)
	}
	if strings.HasPrefix(ref, "-") {
		return fmt.Errorf("orchestrator: sandbox_image %q must not begin with \"-\"", ref)
	}
	if strings.Contains(ref, "://") {
		return fmt.Errorf("orchestrator: sandbox_image %q must be an OCI image reference, not a URL", ref)
	}
	for _, r := range ref {
		if !isOCIImageChar(r) {
			return fmt.Errorf("orchestrator: sandbox_image %q contains invalid character %q", ref, r)
		}
	}

	nameTag := ref
	var digest string
	hasDigest := false
	if at := strings.IndexByte(ref, '@'); at >= 0 {
		if strings.IndexByte(ref[at+1:], '@') >= 0 {
			return fmt.Errorf("orchestrator: sandbox_image %q contains multiple '@' separators", ref)
		}
		nameTag = ref[:at]
		digest = ref[at+1:]
		hasDigest = true
		if err := validateOCIDigest(ref, digest); err != nil {
			return err
		}
	}

	if nameTag == "" {
		return fmt.Errorf("orchestrator: sandbox_image %q is missing an image name", ref)
	}

	name := nameTag
	if colon := strings.LastIndexByte(nameTag, ':'); colon > strings.LastIndexByte(nameTag, '/') {
		tag := nameTag[colon+1:]
		name = nameTag[:colon]
		if tag == "" || len(tag) > maxOCITagBytes || !ociTagPattern.MatchString(tag) {
			return fmt.Errorf("orchestrator: sandbox_image %q has invalid tag %q", ref, tag)
		}
	}

	if name == "" || strings.HasPrefix(name, "/") || strings.HasSuffix(name, "/") || strings.Contains(name, "//") {
		return fmt.Errorf("orchestrator: sandbox_image %q has invalid repository name %q", ref, name)
	}

	parts := strings.Split(name, "/")
	domain := ""
	pathParts := parts
	if len(parts) >= 2 && (strings.ContainsAny(parts[0], ".:") || parts[0] == "localhost") {
		if err := validateOCIDomain(ref, parts[0]); err != nil {
			return err
		}
		domain = parts[0]
		pathParts = parts[1:]
	}
	if len(pathParts) == 0 {
		return fmt.Errorf("orchestrator: sandbox_image %q is missing a repository path", ref)
	}
	for _, seg := range pathParts {
		if !ociPathComponentPattern.MatchString(seg) {
			return fmt.Errorf("orchestrator: sandbox_image %q has invalid path component %q", ref, seg)
		}
	}

	// Refuse digest-less pulls from the uncontrolled Docker Hub grain/...
	// namespace: a bare grain/... reference resolves to
	// docker.io/grain/..., which this project does not control.
	if !hasDigest && isDockerHubGrainNamespace(domain, pathParts) {
		return fmt.Errorf("orchestrator: sandbox_image %q must not pull digest-less grain/... image; pin an @sha256:... digest or use an explicit registry/namespace", ref)
	}
	return nil
}

func isOCIImageChar(r rune) bool {
	return (r >= 'a' && r <= 'z') ||
		(r >= 'A' && r <= 'Z') ||
		(r >= '0' && r <= '9') ||
		r == '.' || r == '_' || r == '/' || r == ':' || r == '@' || r == '-'
}

func validateOCIDomain(ref, domain string) error {
	host := domain
	if colon := strings.IndexByte(domain, ':'); colon >= 0 {
		if strings.IndexByte(domain[colon+1:], ':') >= 0 {
			return fmt.Errorf("orchestrator: sandbox_image %q has invalid registry %q", ref, domain)
		}
		host = domain[:colon]
		portStr := domain[colon+1:]
		port, err := strconv.Atoi(portStr)
		if err != nil || portStr == "" || port < 1 || port > 65535 {
			return fmt.Errorf("orchestrator: sandbox_image %q has invalid registry port %q", ref, portStr)
		}
	}
	if host == "" || strings.HasPrefix(host, ".") || strings.HasSuffix(host, ".") || strings.Contains(host, "..") {
		return fmt.Errorf("orchestrator: sandbox_image %q has invalid registry host %q", ref, host)
	}
	for _, label := range strings.Split(host, ".") {
		if !ociHostLabelPattern.MatchString(label) {
			return fmt.Errorf("orchestrator: sandbox_image %q has invalid registry host %q", ref, host)
		}
	}
	return nil
}

func validateOCIDigest(ref, digest string) error {
	algo, encoded, ok := strings.Cut(digest, ":")
	if !ok || algo == "" || encoded == "" || !ociDigestAlgoPattern.MatchString(algo) {
		return fmt.Errorf("orchestrator: sandbox_image %q has invalid digest %q", ref, digest)
	}
	switch algo {
	case "sha256":
		if !ociDigestHex64Pattern.MatchString(encoded) {
			return fmt.Errorf("orchestrator: sandbox_image %q has invalid sha256 digest %q", ref, digest)
		}
	case "sha384":
		if !ociDigestHex96Pattern.MatchString(encoded) {
			return fmt.Errorf("orchestrator: sandbox_image %q has invalid sha384 digest %q", ref, digest)
		}
	case "sha512":
		if !ociDigestHex128Pattern.MatchString(encoded) {
			return fmt.Errorf("orchestrator: sandbox_image %q has invalid sha512 digest %q", ref, digest)
		}
	default:
		if !ociDigestEncodedPattern.MatchString(encoded) {
			return fmt.Errorf("orchestrator: sandbox_image %q has invalid digest %q", ref, digest)
		}
	}
	return nil
}

func isDockerHubGrainNamespace(domain string, pathParts []string) bool {
	if len(pathParts) < 2 || pathParts[0] != "grain" {
		return false
	}
	switch strings.ToLower(domain) {
	case "", "docker.io", "index.docker.io", "registry-1.docker.io":
		return true
	default:
		return false
	}
}

// ValidateToolVolume validates one operator-declared read-only tool volume
// mount.
//
// Both Source and Target must be non-empty clean absolute paths without NUL,
// "..", ".", empty segments, control characters, or ":" (which docker's -v
// syntax treats as a field delimiter and could otherwise smuggle mount options
// such as :rw). Target must not overlap any reserved sandbox path listed in
// capabilities.spec.md §5.1.2 (neither under a reserved path nor an ancestor
// directory that would shadow one).
func ValidateToolVolume(v ToolVolume) error {
	if err := validateToolVolumePath("source", v.Source); err != nil {
		return err
	}
	if err := validateToolVolumePath("target", v.Target); err != nil {
		return err
	}
	if overlapsReservedSandboxPath(v.Target) {
		return fmt.Errorf("orchestrator: tool_volume target %q overlaps a reserved sandbox path", v.Target)
	}
	return nil
}

// ValidateToolVolumes validates a slice of tool volumes and refuses duplicate
// mount targets.
func ValidateToolVolumes(volumes []ToolVolume) error {
	seen := make(map[string]bool, len(volumes))
	for _, v := range volumes {
		if err := ValidateToolVolume(v); err != nil {
			return err
		}
		if seen[v.Target] {
			return fmt.Errorf("orchestrator: duplicate tool_volume target %q", v.Target)
		}
		seen[v.Target] = true
	}
	return nil
}

func validateToolVolumePath(field, p string) error {
	if p == "" {
		return fmt.Errorf("orchestrator: tool_volume %s must not be empty", field)
	}
	for _, r := range p {
		if r < 0x20 || r == 0x7f {
			return fmt.Errorf("orchestrator: tool_volume %s %q contains a control character", field, p)
		}
	}
	if strings.ContainsRune(p, ':') {
		return fmt.Errorf("orchestrator: tool_volume %s %q must not contain ':'", field, p)
	}
	if !protocol.CleanAbsPath(p) {
		return fmt.Errorf("orchestrator: tool_volume %s %q must be a clean absolute path", field, p)
	}
	return nil
}

func overlapsReservedSandboxPath(target string) bool {
	if protocol.ReservedPath(target) {
		return true
	}
	prefix := target + "/"
	for _, f := range toolVolumeReservedFiles {
		if target == f || strings.HasPrefix(target, f+"/") || strings.HasPrefix(f, prefix) {
			return true
		}
	}
	for _, d := range toolVolumeReservedDirs {
		// Inside d (including d itself, with protocol.ReservedPath's
		// /home/debian/.grain/bin/<cmd> exception) was already checked by
		// protocol.ReservedPath above; here we also block any ancestor mount
		// that would shadow d (for example /home, /home/debian, or /etc).
		if strings.HasPrefix(d, prefix) {
			return true
		}
	}
	return strings.HasPrefix("/etc/cron", prefix)
}

// MergeSandboxImage resolves the effective per-run sandbox_image across a set
// of grants. Empty entries are ignored, every non-empty entry is
// validated with ValidateSandboxImage, identical non-empty entries collapse to
// that single reference, and distinct non-empty entries fail clearly before
// sandbox boot.
func MergeSandboxImage(images []string) (string, error) {
	resolved := ""
	for _, img := range images {
		if img == "" {
			continue
		}
		if err := ValidateSandboxImage(img); err != nil {
			return "", err
		}
		if resolved == "" {
			resolved = img
			continue
		}
		if img != resolved {
			return "", fmt.Errorf("orchestrator: conflicting sandbox_image values across grants: %q and %q", resolved, img)
		}
	}
	return resolved, nil
}

// BuildRequiredToolsPreflight validates every executable name in tools against
// ^[a-zA-Z0-9._+-]{1,64}$ (rejecting "." and "..") and returns a POSIX shell
// preflight script that checks `command -v` for every required tool before
// agent or CI steps start.
//
// When tools is empty, it returns ("", nil). When any required tools are
// missing at runtime, the generated script checks every tool, writes a clear
// error naming all missing tools and the configured sandbox_image to stderr,
// and exits non-zero.
func BuildRequiredToolsPreflight(tools []string, image string) (string, error) {
	if len(tools) == 0 {
		return "", nil
	}
	if strings.ContainsRune(image, 0) {
		return "", fmt.Errorf("orchestrator: sandbox_image must not contain NUL")
	}
	seen := make(map[string]bool, len(tools))
	validated := make([]string, 0, len(tools))
	for _, tool := range tools {
		if tool == "." || tool == ".." || !requiredToolNamePattern.MatchString(tool) {
			return "", fmt.Errorf("orchestrator: invalid required_tools executable name %q", tool)
		}
		if seen[tool] {
			continue
		}
		seen[tool] = true
		validated = append(validated, tool)
	}

	imageLabel := image
	if imageLabel == "" {
		imageLabel = "(default)"
	}

	var b strings.Builder
	b.WriteString("#!/bin/sh\n")
	b.WriteString("set -eu\n")
	b.WriteString("missing=\"\"\n")
	b.WriteString("for tool in")
	for _, tool := range validated {
		b.WriteByte(' ')
		b.WriteString(posixSingleQuote(tool))
	}
	b.WriteString("; do\n")
	b.WriteString("  if ! command -v -- \"$tool\" >/dev/null 2>&1; then\n")
	b.WriteString("    if [ -z \"$missing\" ]; then\n")
	b.WriteString("      missing=\"$tool\"\n")
	b.WriteString("    else\n")
	b.WriteString("      missing=\"$missing, $tool\"\n")
	b.WriteString("    fi\n")
	b.WriteString("  fi\n")
	b.WriteString("done\n")
	b.WriteString("if [ -n \"$missing\" ]; then\n")
	fmt.Fprintf(&b, "  printf 'environment preflight failed: missing required tool(s) in sandbox image %%s: %%s\\n' %s \"$missing\" >&2\n", posixSingleQuote(imageLabel))
	b.WriteString("  exit 1\n")
	b.WriteString("fi\n")
	return b.String(), nil
}

func posixSingleQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// unsupportedToolOverridesError reports a clear error when a sandbox backend
// that does not yet support per-run sandbox_image or tool_volumes is asked to
// honor them, rather than silently booting the stock image.
func unsupportedToolOverridesError(sandbox, backend string, shape Shape) error {
	hasImage := strings.TrimSpace(shape.Image) != ""
	hasVolumes := len(shape.ToolVolumes) > 0
	if !hasImage && !hasVolumes {
		return nil
	}
	var requested []string
	if hasImage {
		requested = append(requested, fmt.Sprintf("sandbox_image %q", shape.Image))
	}
	if hasVolumes {
		requested = append(requested, fmt.Sprintf("tool_volumes (%d mount(s))", len(shape.ToolVolumes)))
	}
	return fmt.Errorf("orchestrator: sandbox %q requests per-run %s, which is not yet supported on the %s sandbox backend",
		sandbox, strings.Join(requested, " and "), backend)
}
