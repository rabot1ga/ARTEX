package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"

	"github.com/Autumn-27/artex/db"
)

// baselineReconWorker is the ToolSet worker label used by the deterministic
// baseline recon. It is not an LLM agent: the engine runs scanners directly
// and hands their output to IngestScanBytes, which reuses the exact same
// parser and persistence as the ingest_scan_output tool. The label only
// appears in fact/asset attribution summaries.
const baselineReconWorker = "baseline-recon"

// IngestScanBytes parses scanner output bytes and persists the resulting
// assets + facts into the asset + exploration graphs deterministically — no
// LLM call, no token cost. It reuses the exact same parser (scanReaders) and
// persistence (insert_assets + record_fact) as the ingest_scan_output tool,
// so a baseline recon lands graph records identical to an LLM-driven ingest:
// assets are registered through the asset gate and upserted, facts go through
// the same provenance/dedup rules, and target-shaped free text stays quoted
// inside fact details.
//
// as is the asset store (nil = assets not persisted, facts still recorded);
// ts is the exploration store (required). taskID ties the records to the task.
// format is one of the ingest_scan_output formats (nmap-xml, ffuf-json,
// whatweb-json, httpx-jsonl, gobuster-json, …). data is the raw scanner output.
// The returned map mirrors the ingest_scan_output result keys.
func IngestScanBytes(ctx context.Context, as *db.AssetStore, ts *db.ExplorationStore, taskID int64, format string, data []byte) (map[string]any, error) {
	if ts == nil {
		return nil, fmt.Errorf("exploration store is required")
	}
	read := scanReaders[format]
	if read == nil {
		return nil, fmt.Errorf("unknown scan output format %q", format)
	}
	t := NewToolSet(ts, baselineReconWorker)
	if as != nil {
		t.SetAssetStore(as, nil)
	}
	t.SetTaskID(taskID)

	s := newScanIngest()
	if err := read(bytes.NewReader(data), s); err != nil {
		return nil, fmt.Errorf("could not parse %s output: %w", format, err)
	}

	out := map[string]any{
		"format": format, "hosts": len(s.hosts), "ports": s.Ports, "urls": len(s.urls),
		"events": s.Events, "skipped": s.Skipped, "oversized_lines": s.Oversized,
		"over_cap": s.OverCap, "truncated": s.Truncated, "notable": s.Notable,
	}

	if len(s.Assets) > 0 {
		raw, _ := json.Marshal(map[string]any{"assets": s.Assets})
		r, err := t.insertAssets().Call(ctx, raw, nil)
		if err != nil {
			return out, fmt.Errorf("insert_assets: %w", err)
		}
		if r.IsError {
			return out, fmt.Errorf("insert_assets: %s", r.Flatten())
		}
		var res struct {
			Results []json.RawMessage `json:"results"`
			Errors  []struct {
				Error string `json:"error"`
			} `json:"errors"`
		}
		_ = json.Unmarshal([]byte(r.Flatten()), &res)
		out["assets_written"] = len(res.Results)
		if len(res.Errors) > 0 {
			var errs []string
			for _, e := range res.Errors[:min(len(res.Errors), scanNotableMax)] {
				errs = append(errs, e.Error)
			}
			out["asset_errors"] = map[string]any{"count": len(res.Errors), "first": errs}
		}
	}

	written, existing, errs, err := t.recordScanFacts(s.Facts)
	if err != nil {
		return out, err
	}
	out["facts_written"], out["facts_existing"] = written, existing
	if len(errs) > 0 {
		out["fact_errors"] = errs
	}
	return out, nil
}
