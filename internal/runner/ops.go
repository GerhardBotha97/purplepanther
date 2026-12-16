package runner

import (
	"context"
	"fmt"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/purplepanther/purplepanther/internal/scanapi"
)

type runnerMetrics struct {
	mu              sync.Mutex
	scanRequests    map[string]int64
	scanDurationSum map[string]float64
	scanDurationCnt map[string]int64
	verifyRequests  map[string]int64
	orphansRemoved  int64
}

func newRunnerMetrics() *runnerMetrics {
	return &runnerMetrics{
		scanRequests:    map[string]int64{},
		scanDurationSum: map[string]float64{},
		scanDurationCnt: map[string]int64{},
		verifyRequests:  map[string]int64{},
	}
}

func (r *Runner) recordScanMetrics(result scanapi.Result) {
	r.metrics.mu.Lock()
	defer r.metrics.mu.Unlock()
	key := metricKey(result.Scanner, string(result.Outcome))
	r.metrics.scanRequests[key]++
	r.metrics.scanDurationSum[result.Scanner] += float64(result.DurationMS) / 1000
	r.metrics.scanDurationCnt[result.Scanner]++
}

func (r *Runner) recordVerifyMetrics(status string) {
	r.metrics.mu.Lock()
	defer r.metrics.mu.Unlock()
	r.metrics.verifyRequests[metricKey(status)]++
}

func (r *Runner) recordOrphansRemoved(count int) {
	if count <= 0 {
		return
	}
	r.metrics.mu.Lock()
	defer r.metrics.mu.Unlock()
	r.metrics.orphansRemoved += int64(count)
}

func metricKey(parts ...string) string {
	escaped := make([]string, len(parts))
	for i, part := range parts {
		part = strings.ReplaceAll(part, "\\", "\\\\")
		part = strings.ReplaceAll(part, "\"", "\\\"")
		part = strings.ReplaceAll(part, "\n", " ")
		escaped[i] = part
	}
	return strings.Join(escaped, "|")
}

func splitMetricKey(key string) []string {
	return strings.Split(key, "|")
}

func (r *Runner) handleReady(w http.ResponseWriter, req *http.Request) {
	ctx, cancel := context.WithTimeout(req.Context(), 20*time.Second)
	defer cancel()
	info, err := r.Ready(ctx)
	if err != nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{
			"status": "not_ready",
			"role":   r.role,
			"error":  err.Error(),
		})
		return
	}
	writeJSON(w, http.StatusOK, info)
}

func (r *Runner) handleMetrics(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	var b strings.Builder
	fmt.Fprintf(&b, "# HELP purplepanther_runner_up Runner process is up.\n")
	fmt.Fprintf(&b, "# TYPE purplepanther_runner_up gauge\n")
	fmt.Fprintf(&b, "purplepanther_runner_up{role=%q} 1\n", r.role)
	fmt.Fprintf(&b, "# HELP purplepanther_runner_active_verifications Current verification requests.\n")
	fmt.Fprintf(&b, "# TYPE purplepanther_runner_active_verifications gauge\n")
	fmt.Fprintf(&b, "purplepanther_runner_active_verifications %d\n", len(r.sem))
	fmt.Fprintf(&b, "# HELP purplepanther_runner_active_scans Current scanner requests.\n")
	fmt.Fprintf(&b, "# TYPE purplepanther_runner_active_scans gauge\n")
	fmt.Fprintf(&b, "purplepanther_runner_active_scans %d\n", len(r.scanSem))

	r.metrics.mu.Lock()
	defer r.metrics.mu.Unlock()
	fmt.Fprintf(&b, "# HELP purplepanther_runner_scan_requests_total Completed scanner requests by scanner and outcome.\n")
	fmt.Fprintf(&b, "# TYPE purplepanther_runner_scan_requests_total counter\n")
	scanKeys := sortedKeys(r.metrics.scanRequests)
	for _, key := range scanKeys {
		parts := splitMetricKey(key)
		scanner, outcome := "unknown", "unknown"
		if len(parts) > 0 {
			scanner = parts[0]
		}
		if len(parts) > 1 {
			outcome = parts[1]
		}
		fmt.Fprintf(&b, "purplepanther_runner_scan_requests_total{scanner=%q,outcome=%q} %d\n", scanner, outcome, r.metrics.scanRequests[key])
	}
	fmt.Fprintf(&b, "# HELP purplepanther_runner_scan_duration_seconds Scanner execution duration in seconds.\n")
	fmt.Fprintf(&b, "# TYPE purplepanther_runner_scan_duration_seconds summary\n")
	scanners := map[string]bool{}
	for _, key := range scanKeys {
		parts := splitMetricKey(key)
		if len(parts) > 0 {
			scanners[parts[0]] = true
		}
	}
	scannerNames := make([]string, 0, len(scanners))
	for scanner := range scanners {
		scannerNames = append(scannerNames, scanner)
	}
	sort.Strings(scannerNames)
	for _, scanner := range scannerNames {
		fmt.Fprintf(&b, "purplepanther_runner_scan_duration_seconds_sum{scanner=%q} %s\n", scanner, strconv.FormatFloat(r.metrics.scanDurationSum[scanner], 'f', 6, 64))
		fmt.Fprintf(&b, "purplepanther_runner_scan_duration_seconds_count{scanner=%q} %d\n", scanner, r.metrics.scanDurationCnt[scanner])
	}
	fmt.Fprintf(&b, "# HELP purplepanther_runner_verify_requests_total Completed verification requests by status.\n")
	fmt.Fprintf(&b, "# TYPE purplepanther_runner_verify_requests_total counter\n")
	for _, key := range sortedKeys(r.metrics.verifyRequests) {
		fmt.Fprintf(&b, "purplepanther_runner_verify_requests_total{status=%q} %d\n", key, r.metrics.verifyRequests[key])
	}
	fmt.Fprintf(&b, "# HELP purplepanther_runner_orphans_removed_total Stale runner containers/volumes removed.\n")
	fmt.Fprintf(&b, "# TYPE purplepanther_runner_orphans_removed_total counter\n")
	fmt.Fprintf(&b, "purplepanther_runner_orphans_removed_total %d\n", r.metrics.orphansRemoved)
	_, _ = w.Write([]byte(b.String()))
}

func sortedKeys[V any](values map[string]V) []string {
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}

// Ready checks that the Docker daemon is reachable and that configured images
// for this runner role are digest-valid and present locally.
func (r *Runner) Ready(ctx context.Context) (map[string]any, error) {
	r.readyMu.Lock()
	defer r.readyMu.Unlock()
	readyCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	out, err := r.docker(readyCtx, "info", "--format", "{{.ServerVersion}}")
	if err != nil {
		return nil, fmt.Errorf("docker daemon unavailable: %w", err)
	}
	dockerVersion := strings.TrimSpace(out)
	images := map[string]string{}
	if r.role == RoleVerify || r.role == RoleAll {
		for key, ref := range r.opts.Images {
			images["verify:"+key] = ref
		}
	}
	if r.role == RoleScan || r.role == RoleAll {
		for key, ref := range r.opts.ScannerImages {
			images["scan:"+key] = ref
		}
	}
	for _, key := range sortedKeys(images) {
		ref := strings.TrimSpace(images[key])
		if ref == "" {
			// Optional scanner images may be left unconfigured; the scan
			// handler reports a clear error if one is requested later.
			if strings.HasPrefix(key, "scan:") {
				continue
			}
			return nil, fmt.Errorf("required image for %s is not configured", key)
		}
		if err := validatePinnedImage(ref, r.opts.RequireDigest); err != nil {
			return nil, err
		}
		if _, err := r.docker(readyCtx, "image", "inspect", ref); err != nil {
			return nil, fmt.Errorf("required image %s for %s is not present", ref, key)
		}
	}
	if (r.role == RoleScan || r.role == RoleAll) && strings.TrimSpace(r.opts.ScannerOSVDBVolume) != "" {
		if _, err := r.docker(readyCtx, "volume", "inspect", r.opts.ScannerOSVDBVolume); err != nil {
			return nil, fmt.Errorf("OSV database volume %s is not present", r.opts.ScannerOSVDBVolume)
		}
	}
	return map[string]any{
		"status":         "ready",
		"role":           r.role,
		"docker_version": dockerVersion,
		"images_checked": len(images),
	}, nil
}

func (r *Runner) trackContainer(name string) {
	if name == "" {
		return
	}
	r.activeMu.Lock()
	defer r.activeMu.Unlock()
	if r.activeContainers == nil {
		r.activeContainers = map[string]struct{}{}
	}
	r.activeContainers[name] = struct{}{}
}

func (r *Runner) untrackContainer(name string) {
	r.activeMu.Lock()
	defer r.activeMu.Unlock()
	delete(r.activeContainers, name)
}

func (r *Runner) trackVolume(name string) {
	if name == "" {
		return
	}
	r.activeMu.Lock()
	defer r.activeMu.Unlock()
	if r.activeVolumes == nil {
		r.activeVolumes = map[string]struct{}{}
	}
	r.activeVolumes[name] = struct{}{}
}

func (r *Runner) untrackVolume(name string) {
	r.activeMu.Lock()
	defer r.activeMu.Unlock()
	delete(r.activeVolumes, name)
}

func (r *Runner) activeResources() (map[string]bool, map[string]bool) {
	r.activeMu.Lock()
	defer r.activeMu.Unlock()
	containers := make(map[string]bool, len(r.activeContainers))
	for name := range r.activeContainers {
		containers[name] = true
	}
	volumes := make(map[string]bool, len(r.activeVolumes))
	for name := range r.activeVolumes {
		volumes[name] = true
	}
	return containers, volumes
}

// ReapOrphans removes stale runner containers and scanner volumes for this
// runner's role while skipping resources active in this process.
func (r *Runner) ReapOrphans(ctx context.Context) (int, error) {
	activeContainers, activeVolumes := r.activeResources()
	labels := []string{}
	if r.role == RoleVerify || r.role == RoleAll {
		labels = append(labels, "purplepanther.verify=1")
	}
	if r.role == RoleScan || r.role == RoleAll {
		labels = append(labels, "purplepanther.scan=1")
	}
	removed := 0
	var firstErr error
	seenContainers := map[string]bool{}
	for _, label := range labels {
		out, err := r.docker(ctx, "ps", "-a", "--format", "{{.Names}}", "--filter", "label="+label)
		if err != nil {
			if firstErr == nil {
				firstErr = fmt.Errorf("list containers: %w", err)
			}
			continue
		}
		for _, name := range splitLines(out) {
			if seenContainers[name] || activeContainers[name] {
				continue
			}
			seenContainers[name] = true
			if _, err := r.docker(ctx, "rm", "-f", name); err != nil {
				if firstErr == nil {
					firstErr = fmt.Errorf("remove container %s: %w", name, err)
				}
				continue
			}
			removed++
			r.log.Info("removed orphaned runner container", "container", name)
		}
	}
	if r.role == RoleScan || r.role == RoleAll {
		seenVolumes := map[string]bool{}
		var volumes []string
		if out, err := r.docker(ctx, "volume", "ls", "-q", "--filter", "label=purplepanther.scan=1"); err != nil {
			if firstErr == nil {
				firstErr = fmt.Errorf("list labeled volumes: %w", err)
			}
		} else {
			volumes = append(volumes, splitLines(out)...)
		}
		// Older releases created unlabeled pp-scan-* volumes; reap those too.
		if out, err := r.docker(ctx, "volume", "ls", "-q", "--filter", "name=pp-scan-"); err == nil {
			volumes = append(volumes, splitLines(out)...)
		}
		for _, volume := range volumes {
			if seenVolumes[volume] || activeVolumes[volume] || !strings.HasPrefix(volume, "pp-scan-") {
				continue
			}
			seenVolumes[volume] = true
			if _, err := r.docker(ctx, "volume", "rm", "-f", volume); err != nil {
				if firstErr == nil {
					firstErr = fmt.Errorf("remove volume %s: %w", volume, err)
				}
				continue
			}
			removed++
			r.log.Info("removed orphaned runner volume", "volume", volume)
		}
	}
	r.recordOrphansRemoved(removed)
	return removed, firstErr
}

// CleanupActive force-removes containers/volumes tracked by this process. It
// is used during forced shutdown after graceful drain times out.
func (r *Runner) CleanupActive(ctx context.Context) (int, error) {
	activeContainers, activeVolumes := r.activeResources()
	removed := 0
	var firstErr error
	containerNames := make([]string, 0, len(activeContainers))
	for name := range activeContainers {
		containerNames = append(containerNames, name)
	}
	sort.Strings(containerNames)
	for _, name := range containerNames {
		if _, err := r.docker(ctx, "rm", "-f", name); err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		removed++
		r.untrackContainer(name)
	}
	volumeNames := make([]string, 0, len(activeVolumes))
	for name := range activeVolumes {
		volumeNames = append(volumeNames, name)
	}
	sort.Strings(volumeNames)
	for _, name := range volumeNames {
		if _, err := r.docker(ctx, "volume", "rm", "-f", name); err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		removed++
		r.untrackVolume(name)
	}
	return removed, firstErr
}

func (r *Runner) scannerImageVersion(ctx context.Context, image string) string {
	inspectCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	out, err := r.docker(inspectCtx, "image", "inspect", "--format", `{{index .Config.Labels "org.opencontainers.image.version"}}`, image)
	if err == nil {
		version := strings.TrimSpace(out)
		if version != "" && version != "<no value>" {
			return version
		}
	}
	ref := image
	if index := strings.Index(ref, "@"); index >= 0 {
		ref = ref[:index]
	}
	lastSlash := strings.LastIndex(ref, "/")
	if colon := strings.LastIndex(ref, ":"); colon > lastSlash {
		tag := strings.TrimSpace(ref[colon+1:])
		if tag != "" && tag != "latest" {
			return tag
		}
	}
	return ""
}

func splitLines(value string) []string {
	var out []string
	for _, line := range strings.Split(value, "\n") {
		line = strings.TrimSpace(line)
		if line != "" {
			out = append(out, line)
		}
	}
	return out
}
