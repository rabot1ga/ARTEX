package server

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/egress"
	"github.com/Autumn-27/artex/sandbox"
)

const (
	// BaselineReconEnv toggles the deterministic baseline recon that runs at
	// task creation, before the LLM planner. When on, the basics (nmap, ffuf,
	// whatweb, subfinder, sherlock) are run and ingested without any LLM call,
	// so the planner starts from a pre-filled graph and does not spend tokens
	// redoing the initial reconnaissance. Default on; "0"/"false"/"off"/"no"
	// disables it.
	BaselineReconEnv = "ARTEX_BASELINE_RECON"

	// baselineReconTimeout bounds the whole baseline recon per task. It is
	// deliberately short: the goal is a fast, cheap head start, not a full
	// engagement. The planner still runs afterwards and drives deeper work.
	baselineReconTimeout = 12 * time.Minute

	// baselineFfufWordlist is the small directory wordlist baked into the
	// worker image. The full SecLists is intentionally not baked (multi-GB).
	baselineFfufWordlist = "/usr/share/wordlists/dirb/common.txt"

	// baselineNmapTopPorts is the nmap --top-ports count for the baseline.
	baselineNmapTopPorts = 1000

	// baselineMaxNmapTargets caps how many hosts one baseline nmap sweep
	// covers, so a task with a wide scope stays within the time budget.
	baselineMaxNmapTargets = 20

	// baselineMaxFfufTargets caps how many web targets get directory fuzzing.
	baselineMaxFfufTargets = 10

	// Baseline time budget (seconds). The whole recon is time-boxed by
	// baselineReconTimeout; these sub-budgets allocate it across the stages so
	// a low-rate noise profile still finishes: the per-stage target caps are
	// derived from the estimated per-target time (scan size / rps), so quiet
	// profiles scan fewer targets instead of overrunning the timeout.
	baselineNmapBudget = 5 * time.Minute
	baselineFfufBudget = 5 * time.Minute

	// baselineWordlistLines is the conservative estimate of the dirb
	// common.txt size used to estimate ffuf time when the real size cannot be
	// measured (the actual count is measured in the sandbox at runtime).
	baselineWordlistLines = 4000
)

// baselineReconEnabled reports whether the deterministic baseline recon runs.
func baselineReconEnabled() bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv(BaselineReconEnv))) {
	case "0", "false", "off", "no":
		return false
	}
	return true
}

// baselineTarget is one in-scope target the baseline recon scans.
type baselineTarget struct {
	Kind  string // "ip" | "cidr" | "domain" | "url"
	Value string
}

// baselineRecon runs the deterministic baseline recon for a task. It scans the
// in-scope targets with nmap / ffuf / whatweb / subfinder / sherlock, ingests
// the results into the asset + exploration graphs (no LLM, no token cost), and
// records a "baseline recon" fact so the planner builds on the results instead
// of redoing the basics.
//
// It is called from startTaskEngine after goal decomposition and before the
// engine loops start, so the planner sees the pre-filled graph on its first
// round. It is fail-soft and time-boxed: any failure is logged and the engine
// still starts. It only runs in sandbox=required mode, because the scanners
// live in the worker container and are reached through the task sandbox.
func (e *Engine) baselineRecon(ctx context.Context, t *Task) {
	if !baselineReconEnabled() || e.sandboxMode != sandbox.ModeRequired {
		return
	}
	taskID, err := strconv.ParseInt(t.ID, 10, 64)
	if err != nil || taskID <= 0 {
		return
	}
	if t.Store == nil {
		return
	}

	sctx, cancel := context.WithTimeout(e.withTaskSandbox(ctx, t.ID), baselineReconTimeout)
	defer cancel()

	targets := e.baselineTargets(t)
	if len(targets) == 0 {
		e.emitActivity(t, db.Activity{Worker: baselineReconWorker, Kind: "system",
			Summary: "baseline recon: no in-scope targets, skipped"})
		return
	}
	e.emitActivity(t, db.Activity{Worker: baselineReconWorker, Kind: "system",
		Summary: fmt.Sprintf("baseline recon: deterministic scan on %d in-scope target(s), no LLM", len(targets))})

	var as *db.AssetStore
	if e.m != nil {
		as = e.m.Assets()
	}
	summary := e.runBaselineScan(sctx, t, taskID, as, t.Store, targets)
	e.recordBaselineFact(t, summary)
	e.emitActivity(t, db.Activity{Worker: baselineReconWorker, Kind: "system",
		Summary: "baseline recon: " + summary})
}

// baselineReconWorker is the actor label used in baseline recon activities.
const baselineReconWorker = "baseline-recon"

// baselineTargets enumerates the in-scope hosts to recon. It reads the task's
// scope rows (domains, IPs, CIDRs); when the scope is empty it falls back to
// URLs / IPs parsed out of the description and goal. Only in-scope targets are
// returned — the sandbox egress proxy is the hard backstop, but we do not
// hand the recon a target that is not in the task scope.
func (e *Engine) baselineTargets(t *Task) []baselineTarget {
	taskID, _ := strconv.ParseInt(t.ID, 10, 64)
	var out []baselineTarget
	seen := map[string]bool{}
	add := func(k, v string) {
		v = strings.TrimSpace(v)
		if v == "" || seen[k+"\x00"+v] {
			return
		}
		seen[k+"\x00"+v] = true
		out = append(out, baselineTarget{Kind: k, Value: v})
	}

	if e.m != nil && e.m.Assets() != nil && taskID > 0 {
		if scopes, err := e.m.Assets().ListTaskScopeWithSources(taskID); err == nil {
			for _, s := range scopes {
				switch s.Kind {
				case "root_domain", "subdomain":
					add("domain", s.Domain)
				case "ip":
					// stored as a /32 CIDR in the net column
					add("ip", stripHostCIDR(s.Net))
				case "cidr":
					add("cidr", s.Net)
				}
			}
		}
	}

	// Fallback: parse targets from the description + goal when scope is empty.
	if len(out) == 0 {
		for _, raw := range []string{t.Description, t.Goal} {
			for _, tg := range parseBaselineTargets(raw) {
				add(tg.Kind, tg.Value)
			}
		}
	}
	return out
}

// stripHostCIDR turns "1.2.3.4/32" into "1.2.3.4" (and leaves CIDRs alone).
func stripHostCIDR(v string) string {
	v = strings.TrimSpace(v)
	if strings.Contains(v, "/") {
		if ip := strings.SplitN(v, "/", 2)[0]; net.ParseIP(ip) != nil {
			if strings.HasSuffix(v, "/32") || strings.HasSuffix(v, "/128") {
				return ip
			}
		}
	}
	return v
}

// runBaselineScan runs the per-tool recon and ingests the results. It returns a
// one-line summary of what ran.
func (e *Engine) runBaselineScan(ctx context.Context, t *Task, taskID int64, as *db.AssetStore, ts *db.ExplorationStore, targets []baselineTarget) string {
	profile := egress.CurrentProfile()
	rps := int(profile.RPS + 0.5)
	if rps < 1 {
		rps = 1
	}
	conc := profile.MaxPerHost
	if conc < 1 {
		conc = 1
	}
	timing := map[string]string{"quiet": "-T2", "balanced": "-T3", "aggressive": "-T4"}[profile.Name]
	if timing == "" {
		timing = "-T3"
	}

	var parts []string

	// Budget-aware target caps. Each scan's per-target time is estimated from
	// its size divided by the profile rate (nmap: top-ports probes; ffuf: the
	// wordlist size). The sub-budgets then cap how many targets each stage
	// covers so a slow (quiet) profile still finishes inside the overall
	// timeout instead of being killed mid-scan. Caps are at least 1 target so
	// a low-rate profile still gets a minimal sweep.
	nmapPerHostSec := float64(baselineNmapTopPorts) / float64(rps)
	if nmapPerHostSec < 1 {
		nmapPerHostSec = 1
	}
	nmapCap := int(baselineNmapBudget.Seconds() / nmapPerHostSec)
	if nmapCap < 1 {
		nmapCap = 1
	}
	if nmapCap > baselineMaxNmapTargets {
		nmapCap = baselineMaxNmapTargets
	}
	wordlistLines := baselineWordlistLines
	if n, err := e.baselineWordlistSize(ctx); err == nil && n > 0 {
		wordlistLines = n
	}
	ffufPerTargetSec := float64(wordlistLines) / float64(rps)
	if ffufPerTargetSec < 1 {
		ffufPerTargetSec = 1
	}
	ffufCap := int(baselineFfufBudget.Seconds() / ffufPerTargetSec)
	if ffufCap < 1 {
		ffufCap = 1
	}
	if ffufCap > baselineMaxFfufTargets {
		ffufCap = baselineMaxFfufTargets
	}

	// 1. nmap — port sweep over IP / CIDR / domain targets.
	var nmapTargets []string
	for _, tg := range targets {
		switch tg.Kind {
		case "ip", "cidr", "domain":
			nmapTargets = append(nmapTargets, tg.Value)
		}
	}
	if len(nmapTargets) > nmapCap {
		nmapTargets = nmapTargets[:nmapCap]
	}
	if len(nmapTargets) > 0 {
		cmd := fmt.Sprintf("mkdir -p recon && nmap %s --top-ports %d --max-rate %d --max-retries 2 -oX recon/nmap.xml %s && cat recon/nmap.xml",
			timing, baselineNmapTopPorts, rps, shellQuoteList(nmapTargets))
		out := e.runBaselineCmd(ctx, cmd)
		if out != "" {
			if res, err := agent.IngestScanBytes(ctx, as, ts, taskID, "nmap-xml", []byte(out)); err != nil {
				log.Printf("[baseline-recon] task %s nmap ingest: %v", t.ID, err)
			} else {
				parts = append(parts, fmt.Sprintf("nmap: %v host(s), %v port(s)", res["hosts"], res["ports"]))
			}
		}
	}

	// 2. whatweb — cheap web fingerprint (1 request) over domain / URL targets.
	var webTargets []string
	for _, tg := range targets {
		switch tg.Kind {
		case "domain":
			webTargets = append(webTargets, "https://"+tg.Value, "http://"+tg.Value)
		case "url":
			webTargets = append(webTargets, tg.Value)
		}
	}
	if len(webTargets) > 0 {
		cmd := fmt.Sprintf("mkdir -p recon && whatweb -a 1 --no-errors --log-json recon/whatweb.json %s && cat recon/whatweb.json",
			shellQuoteList(webTargets))
		out := e.runBaselineCmd(ctx, cmd)
		if out != "" {
			if res, err := agent.IngestScanBytes(ctx, as, ts, taskID, "whatweb-json", []byte(out)); err != nil {
				log.Printf("[baseline-recon] task %s whatweb ingest: %v", t.ID, err)
			} else {
				parts = append(parts, fmt.Sprintf("whatweb: %v url(s)", res["urls"]))
			}
		}
	}

	// 3. ffuf — directory fuzz over web targets with the small baked wordlist.
	var ffufTargets []string
	for _, tg := range targets {
		if tg.Kind == "url" {
			ffufTargets = append(ffufTargets, tg.Value)
		} else if tg.Kind == "domain" {
			ffufTargets = append(ffufTargets, "https://"+tg.Value+"/FUZZ", "http://"+tg.Value+"/FUZZ")
		}
	}
	if len(ffufTargets) > ffufCap {
		ffufTargets = ffufTargets[:ffufCap]
	}
	for _, fuzzURL := range ffufTargets {
		cmd := fmt.Sprintf("mkdir -p recon && ffuf -u %s -w %s -of json -o recon/ffuf.json -rate %d -t %d -timeout 10 -q && cat recon/ffuf.json",
			shellQuote(fuzzURL), baselineFfufWordlist, rps, conc)
		out := e.runBaselineCmd(ctx, cmd)
		if out != "" {
			if res, err := agent.IngestScanBytes(ctx, as, ts, taskID, "ffuf-json", []byte(out)); err != nil {
				log.Printf("[baseline-recon] task %s ffuf ingest: %v", t.ID, err)
			} else {
				parts = append(parts, fmt.Sprintf("ffuf(%s): %v url(s)", fuzzURL, res["urls"]))
			}
		}
	}

	// 4. subfinder — passive subdomain enum over domain targets (OSINT, no
	// target contact). Results are recorded as a third_party_intel fact.
	var domains []string
	for _, tg := range targets {
		if tg.Kind == "domain" {
			domains = append(domains, tg.Value)
		}
	}
	for _, d := range domains {
		cmd := fmt.Sprintf("mkdir -p recon && subfinder -d %s -silent -o recon/subfinder.txt && cat recon/subfinder.txt", shellQuote(d))
		out := e.runBaselineCmd(ctx, cmd)
		subs := splitLines(out)
		if len(subs) > 0 {
			e.recordOSINTFact(t, ts, "subfinder", d, subs)
			parts = append(parts, fmt.Sprintf("subfinder(%s): %d subdomain(s)", d, len(subs)))
		}
	}

	// 5. sherlock — username OSINT. Only runs when a username is derivable
	// from the task (description/goal), since sherlock needs a username.
	if username := baselineUsername(t); username != "" {
		cmd := fmt.Sprintf("mkdir -p recon && sherlock %s --timeout 10 -o recon/sherlock.txt && cat recon/sherlock.txt", shellQuote(username))
		out := e.runBaselineCmd(ctx, cmd)
		sites := sherlockFoundSites(out)
		if len(sites) > 0 {
			e.recordOSINTFact(t, ts, "sherlock", username, sites)
			parts = append(parts, fmt.Sprintf("sherlock(%s): %d site(s)", username, len(sites)))
		}
	}

	if len(parts) == 0 {
		return "no scanner produced output"
	}
	return strings.Join(parts, "; ")
}

// baselineWordlistSize measures the actual line count of the ffuf wordlist in
// the sandbox, so the ffuf time estimate matches reality. A measurement failure
// falls back to baselineWordlistLines.
func (e *Engine) baselineWordlistSize(ctx context.Context) (int, error) {
	out := e.runBaselineCmd(ctx, "wc -l < "+baselineFfufWordlist+" 2>/dev/null")
	out = strings.TrimSpace(out)
	if out == "" {
		return 0, fmt.Errorf("wordlist %s not readable", baselineFfufWordlist)
	}
	return strconv.Atoi(out)
}

// runBaselineCmd runs a shell command in the task sandbox and returns stdout.
// An empty result means the command failed or produced no output; the caller
// treats that as "skip this tool".
func (e *Engine) runBaselineCmd(ctx context.Context, cmd string) string {
	resp, err := agent.ExecInSandbox(ctx, []string{"bash", "-c", cmd}, "", 0, nil)
	if err != nil {
		log.Printf("[baseline-recon] exec failed: %v", err)
		return ""
	}
	if resp.ExitCode != 0 && resp.Stdout == "" {
		return ""
	}
	return resp.Stdout
}

// recordBaselineFact records the deterministic baseline recon result as a fact
// so the planner knows the basics are already done and builds on them instead
// of redoing the initial reconnaissance. It is deduplicated by summary+detail
// so re-running a task does not duplicate the fact.
func (e *Engine) recordBaselineFact(t *Task, summary string) {
	if t.Store == nil {
		return
	}
	factSummary := "baseline recon (deterministic, no LLM) completed: " + summary
	detail := "Deterministic baseline recon ran at task creation before the planner: nmap port sweep, whatweb fingerprint, ffuf directory fuzz, subfinder passive subdomains and (when a username is present) sherlock username OSINT. Results were ingested into the asset and exploration graphs. The planner should build on these results and drive deeper, targeted work rather than redoing the basic reconnaissance. Summary: " + summary
	if factExists(t.Store, factSummary, detail) {
		return
	}
	payload := map[string]any{
		"summary":    factSummary,
		"source":     "tool_output",
		"confidence": "observed",
		"detail":     detail,
	}
	if _, err := t.Store.AddNode(db.KindFact, payload, 0, "", "baseline-recon", nil); err != nil {
		log.Printf("[baseline-recon] task %s fact: %v", t.ID, err)
	}
}

// factExists reports whether a fact with the exact summary and detail already
// exists in the store. The baseline recon is deterministic, so a task retry
// would produce identical facts; skipping duplicates keeps the graph clean and
// avoids confusing the planner with repeated records.
func factExists(ts *db.ExplorationStore, summary, detail string) bool {
	key := summary + "\x00" + detail
	for before, more := int64(0), true; more; {
		nodes, more2, err := ts.ListByKindPage(db.KindFact, before, 500)
		if err != nil {
			return false
		}
		for _, n := range nodes {
			var p struct {
				Summary string `json:"summary"`
				Detail  string `json:"detail"`
			}
			if json.Unmarshal(n.Payload, &p) == nil && p.Summary+"\x00"+p.Detail == key {
				return true
			}
			before = n.ID
		}
		more = more2
	}
	return false
}

// recordOSINTFact records a passive-OSINT result (subfinder subdomains,
// sherlock accounts) as a third_party_intel fact. These tools' output is not a
// scan_ingest format, so they are recorded as facts; asset registration for
// discovered subdomains happens during LLM work if the planner wants it.
func (e *Engine) recordOSINTFact(t *Task, ts *db.ExplorationStore, tool, subject string, items []string) {
	if ts == nil || len(items) == 0 {
		return
	}
	summary := fmt.Sprintf("%s (%s) found %d item(s) for %s", tool, "passive OSINT", len(items), subject)
	detail := tool + " passive OSINT for " + subject + ": " + strings.Join(items, ", ")
	if factExists(ts, summary, detail) {
		return
	}
	payload := map[string]any{
		"summary":    summary,
		"source":     "third_party_intel",
		"confidence": "observed",
		"detail":     detail,
	}
	if _, err := ts.AddNode(db.KindFact, payload, 0, "", "baseline-recon", nil); err != nil {
		log.Printf("[baseline-recon] task %s %s fact: %v", t.ID, tool, err)
	}
}

// baselineUsername extracts a username for sherlock from the task text. It looks
// for an email address (the local part) or a bare single-token username that
// looks like a handle. It returns "" when no plausible username is found.
func baselineUsername(t *Task) string {
	text := strings.TrimSpace(t.Description + " " + t.Goal)
	if email := regexp.MustCompile(`[\w.+-]+@[\w.-]+\.\w{2,}`).FindString(text); email != "" {
		if at := strings.Index(email, "@"); at > 0 {
			return email[:at]
		}
	}
	return ""
}

// parseBaselineTargets extracts URLs and IPv4 addresses from free text. Used
// as a fallback when the task scope is empty.
func parseBaselineTargets(text string) []baselineTarget {
	var out []baselineTarget
	seen := map[string]bool{}
	add := func(k, v string) {
		if seen[k+"\x00"+v] {
			return
		}
		seen[k+"\x00"+v] = true
		out = append(out, baselineTarget{Kind: k, Value: v})
	}
	for _, m := range regexp.MustCompile(`https?://[^\s"'<>)\]]+`).FindAllString(text, -1) {
		if u, err := url.Parse(m); err == nil && u.Host != "" {
			add("url", m)
		}
	}
	for _, m := range regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}(?::\d+)?\b`).FindAllString(text, -1) {
		host := strings.SplitN(m, ":", 2)[0]
		if net.ParseIP(host) != nil {
			add("ip", host)
		}
	}
	return out
}

// shellQuoteList single-quotes each element and joins with spaces. It uses
// the package shellQuote helper (see customtool.go).
func shellQuoteList(items []string) string {
	quoted := make([]string, len(items))
	for i, it := range items {
		quoted[i] = shellQuote(it)
	}
	return strings.Join(quoted, " ")
}

// splitLines splits text into trimmed, non-empty lines.
func splitLines(s string) []string {
	var out []string
	sc := bufio.NewScanner(bytes.NewReader([]byte(s)))
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line != "" {
			out = append(out, line)
		}
	}
	return out
}

// sherlockFoundSites extracts the site names from sherlock's output. Sherlock
// prints found sites under a "[+]" marker with a URL; we keep the host part.
func sherlockFoundSites(s string) []string {
	var out []string
	for _, line := range splitLines(s) {
		if !strings.Contains(line, "[+]") {
			continue
		}
		// Take the URL after the marker, then the host.
		idx := strings.Index(line, "://")
		if idx < 0 {
			continue
		}
		rest := line[idx+3:]
		if h := strings.SplitN(rest, "/", 2)[0]; h != "" {
			out = append(out, h)
		}
	}
	return out
}
