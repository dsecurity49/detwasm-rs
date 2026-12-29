#![deny(clippy::disallowed_types)]
#![warn(missing_docs)]
//! Self-contained, zero-dependency HTML + SVG deterministic simulation audit report generator.
//!
//! Renders an interactive dark-mode swimlane timeline (nodes, partitions, crashes, commits,
//! violations), Antithesis-style `sometimes!` & numeric/boolean guidance scorecards, and a
//! copyable `detwasm replay` command from any [`detwasm_types::TraceEntry`] sequence.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::path::Path;

use detwasm_sim::{AssertionMatrix, AssertionStatus, GuidanceSummary};
use detwasm_types::{DetError, TraceEntry, TraceEntryV2, node_sentinel, trace_kind};

/// High-level pass/fail/vacuous classification for an audit report.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReportStatus {
    /// All invariants held and all required `sometimes!` properties were reached.
    Passed,
    /// A safety invariant, linearizability check, or guest assertion failed.
    Failed(String),
    /// No safety violation occurred, but required `sometimes!` properties had zero hits.
    Vacuous(Vec<String>),
}

/// Complete input bundle for [`render_html_report`] and [`export_html_report`].
#[derive(Debug, Clone)]
pub struct HtmlReportInput {
    /// Report title shown in the header.
    pub title: String,
    /// Root simulation seed.
    pub seed: u64,
    /// Overall pass/fail/vacuous status.
    pub status: ReportStatus,
    /// Final hex-encoded cluster or socket Merkle root.
    pub merkle_root: String,
    /// Optional copyable CLI command to reproduce this exact run.
    pub replay_cmd: Option<String>,
    /// Chronological deterministic trace entries to render on the SVG swimlane.
    pub entries: Vec<TraceEntry>,
    /// Merged `sometimes!` reachability hit counts.
    pub sometimes_counts: BTreeMap<String, u64>,
    /// Any required `sometimes!` properties with zero hits.
    pub missing_sometimes: Vec<String>,
    /// Optional merged numeric/boolean guidance extrema.
    pub guidance: Option<GuidanceSummary>,
    /// Optional 5-state Antithesis assertion matrix (`AlwaysPassed`, `AlwaysFailed`, `SometimesReached`, `SometimesUnreached`, `UnreachableHit`).
    pub assertion_matrix: Option<AssertionMatrix>,
}

fn escape_html(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}

fn hex_prefix8(bytes: &[u8]) -> String {
    let n = bytes.len().min(8);
    let mut s = String::with_capacity(n * 2);
    for b in &bytes[..n] {
        let _ = write!(s, "{b:02x}");
    }
    s
}

struct ReportEvent {
    sim_time_ns: u64,
    seq_id: u64,
    node_id: u32,
    is_cluster: bool,
    event_kind: u16,
    flags: u32,
    detail_hex: String,
}

fn event_color(kind: u16) -> &'static str {
    match kind {
        trace_kind::VIOLATION => "#f43f5e",
        trace_kind::NODE_CRASH | trace_kind::GUEST_TRAP | trace_kind::FUEL_EXHAUSTED => "#ef4444",
        trace_kind::BAILOUT_1202 => "#dc2626",
        trace_kind::NODE_RESTART => "#22d3ee",
        trace_kind::PARTITION_ON | trace_kind::MSG_DROPPED | trace_kind::STALE_DROPPED => "#f59e0b",
        trace_kind::PARTITION_OFF => "#84cc16",
        trace_kind::COMMIT | trace_kind::SYNC_COMMIT => "#10b981",
        trace_kind::DELIVER_MSG => "#818cf8",
        trace_kind::CLIENT_WRITE | trace_kind::DISK_WRITE => "#c084fc",
        _ => "#94a3b8",
    }
}

/// Renders a deterministic, self-contained HTML + SVG audit report string from v1 [`TraceEntry`] records.
pub fn render_html_report(input: &HtmlReportInput) -> String {
    let events: Vec<ReportEvent> = input
        .entries
        .iter()
        .map(|e| ReportEvent {
            sim_time_ns: e.sim_time_ns,
            seq_id: e.seq_id,
            node_id: u32::from(e.node_id),
            is_cluster: e.node_id == u16::MAX,
            event_kind: e.event_kind,
            flags: e.flags,
            detail_hex: hex_prefix8(&e.state_merkle_root),
        })
        .collect();
    render_html_report_inner(input, &events, false)
}

/// Renders a deterministic, self-contained HTML + SVG audit report string from v2 [`TraceEntryV2`] records,
/// preserving full 32-bit node IDs and causal metadata.
pub fn render_html_report_v2(input: &HtmlReportInput, entries_v2: &[TraceEntryV2]) -> String {
    let events: Vec<ReportEvent> = entries_v2
        .iter()
        .map(|e| {
            let nid = e.node_id();
            ReportEvent {
                sim_time_ns: e.sim_time_ns(),
                seq_id: e.seq_id(),
                node_id: nid,
                is_cluster: node_sentinel::is_reserved(nid),
                event_kind: e.kind(),
                flags: u32::from(e.flags()),
                detail_hex: hex_prefix8(&e.payload_or_hash),
            }
        })
        .collect();
    render_html_report_inner(input, &events, true)
}

fn render_html_report_inner(
    input: &HtmlReportInput,
    events: &[ReportEvent],
    is_v2: bool,
) -> String {
    let mut html = String::with_capacity(16 * 1024);

    let (badge_cls, badge_text, detail_banner) = match &input.status {
        ReportStatus::Passed => ("pass", "PASSED", None),
        ReportStatus::Failed(reason) => ("fail", "VIOLATION", Some(reason.clone())),
        ReportStatus::Vacuous(missing) => (
            "warn",
            "VACUOUS",
            Some(format!(
                "Unreached sometimes! properties: {}",
                missing.join(", ")
            )),
        ),
    };

    // Collect sorted node IDs and time range for SVG swimlane.
    let mut nodes: BTreeSet<u32> = BTreeSet::new();
    let mut max_t: u64 = 1;
    let mut violation_count = 0usize;
    let mut fault_count = 0usize;
    for e in events {
        let lane_key = if e.is_cluster { u32::MAX } else { e.node_id };
        nodes.insert(lane_key);
        if e.sim_time_ns > max_t {
            max_t = e.sim_time_ns;
        }
        if e.event_kind == trace_kind::VIOLATION {
            violation_count += 1;
        }
        if matches!(
            e.event_kind,
            trace_kind::PARTITION_ON
                | trace_kind::PARTITION_OFF
                | trace_kind::NODE_CRASH
                | trace_kind::NODE_RESTART
        ) {
            fault_count += 1;
        }
    }
    if nodes.is_empty() {
        nodes.insert(0);
    }
    let node_list: Vec<u32> = nodes.into_iter().collect();
    let lane_h: usize = 46;
    let top_pad: usize = 36;
    let left_pad: usize = 88;
    let svg_w: usize = 1040;
    let plot_w: usize = svg_w - left_pad - 28;
    let svg_h: usize = top_pad + node_list.len() * lane_h + 24;

    let _ = write!(
        html,
        r#"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8"/>
<meta name="viewport" content="width=device-width, initial-scale=1"/>
<title>{title} — DetWasm Audit Report</title>
<style>
  :root {{
    --bg:#0b0f19; --card:#111827; --border:#1f2937; --fg:#e5e7eb; --muted:#9ca3af;
    --pass:#10b981; --fail:#f43f5e; --warn:#f59e0b; --accent:#6366f1;
  }}
  * {{ box-sizing:border-box; }}
  body {{ margin:0; padding:24px; background:var(--bg); color:var(--fg); font:14px/1.5 ui-sans-serif,system-ui,-apple-system,sans-serif; }}
  .wrap {{ max-width:1120px; margin:0 auto; }}
  .hdr {{ display:flex; align-items:center; justify-content:space-between; gap:16px; margin-bottom:20px; flex-wrap:wrap; }}
  h1 {{ margin:0; font-size:20px; letter-spacing:-0.01em; }}
  h2 {{ margin:24px 0 10px; font-size:15px; color:#cbd5e1; text-transform:uppercase; letter-spacing:0.06em; }}
  .badge {{ padding:4px 12px; border-radius:999px; font-weight:700; font-size:12px; letter-spacing:0.06em; }}
  .badge.pass {{ background:#064e3b; color:#6ee7b7; border:1px solid #10b981; }}
  .badge.fail {{ background:#4c0519; color:#fda4af; border:1px solid #f43f5e; }}
  .badge.warn {{ background:#451a03; color:#fcd34d; border:1px solid #f59e0b; }}
  .grid {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(170px,1fr)); gap:12px; margin-bottom:16px; }}
  .kpi {{ background:var(--card); border:1px solid var(--border); border-radius:10px; padding:12px 14px; }}
  .kpi .lbl {{ font-size:11px; color:var(--muted); text-transform:uppercase; letter-spacing:0.05em; }}
  .kpi .val {{ font-size:18px; font-weight:700; font-family:ui-monospace,SFMono-Regular,monospace; margin-top:4px; }}
  .banner {{ background:#4c0519; border:1px solid #f43f5e; border-radius:10px; padding:12px 14px; margin-bottom:16px; font-family:ui-monospace,monospace; color:#fecdd3; }}
  .banner.warn {{ background:#451a03; border-color:#f59e0b; color:#fde68a; }}
  .card {{ background:var(--card); border:1px solid var(--border); border-radius:12px; padding:16px; margin-bottom:16px; overflow-x:auto; }}
  .cmd {{ display:flex; align-items:center; justify-content:space-between; gap:12px; background:#030712; border:1px solid var(--border); border-radius:8px; padding:10px 12px; font-family:ui-monospace,monospace; font-size:12px; }}
  .cmd button {{ background:var(--accent); color:white; border:0; border-radius:6px; padding:6px 10px; cursor:pointer; font-weight:600; }}
  table {{ width:100%; border-collapse:collapse; font-size:13px; }}
  th, td {{ text-align:left; padding:8px 10px; border-bottom:1px solid var(--border); }}
  th {{ color:var(--muted); font-weight:600; font-size:11px; text-transform:uppercase; letter-spacing:0.05em; }}
  code {{ font-family:ui-monospace,SFMono-Regular,monospace; font-size:12px; }}
  .legend {{ display:flex; gap:14px; flex-wrap:wrap; font-size:12px; color:var(--muted); margin-bottom:8px; }}
  .dot {{ display:inline-block; width:10px; height:10px; border-radius:50%; margin-right:5px; vertical-align:middle; }}
  .filter {{ margin-bottom:10px; }}
  .filter select {{ background:#030712; color:var(--fg); border:1px solid var(--border); border-radius:6px; padding:5px 10px; }}
</style>
</head>
<body>
<div class="wrap">
  <div class="hdr">
    <h1>{title}</h1>
    <span class="badge {badge_cls}">{badge_text}</span>
  </div>
  <div class="grid">
    <div class="kpi"><div class="lbl">Seed</div><div class="val">{seed}</div></div>
    <div class="kpi"><div class="lbl">Nodes</div><div class="val">{nodes_n}</div></div>
    <div class="kpi"><div class="lbl">Trace Events</div><div class="val">{events_n}</div></div>
    <div class="kpi"><div class="lbl">Fault Events</div><div class="val">{fault_count}</div></div>
    <div class="kpi"><div class="lbl">Violations</div><div class="val">{violation_count}</div></div>
    <div class="kpi"><div class="lbl">Merkle Root</div><div class="val">{merkle_short}</div></div>
  </div>
"#,
        title = escape_html(&input.title),
        badge_cls = badge_cls,
        badge_text = badge_text,
        seed = input.seed,
        nodes_n = node_list.len(),
        events_n = events.len(),
        fault_count = fault_count,
        violation_count = violation_count,
        merkle_short = escape_html(&input.merkle_root.chars().take(16).collect::<String>()),
    );

    if let Some(detail) = detail_banner {
        let cls = if badge_cls == "warn" {
            "banner warn"
        } else {
            "banner"
        };
        let _ = writeln!(
            html,
            r#"  <div class="{cls}">{}</div>"#,
            escape_html(&detail)
        );
    }

    if let Some(ref cmd) = input.replay_cmd {
        let esc = escape_html(cmd);
        let _ = writeln!(
            html,
            r#"  <div class="card"><div class="cmd"><code id="repro-cmd">{esc}</code><button onclick="navigator.clipboard?.writeText(document.getElementById('repro-cmd').textContent)">Copy Replay</button></div></div>"#
        );
    }

    // Pre-compute plotted event indices so downsampling is explicitly disclosed in the report.
    let step = (events.len() / 600).max(1);
    let mut plotted_indices: Vec<(usize, bool)> = Vec::new();
    for (idx, e) in events.iter().enumerate() {
        let must_keep = matches!(
            e.event_kind,
            trace_kind::VIOLATION
                | trace_kind::NODE_CRASH
                | trace_kind::NODE_RESTART
                | trace_kind::PARTITION_ON
                | trace_kind::PARTITION_OFF
                | trace_kind::GUEST_TRAP
                | trace_kind::FUEL_EXHAUSTED
                | trace_kind::BAILOUT_1202
                | trace_kind::MSG_DROPPED
                | trace_kind::STALE_DROPPED
        );
        if must_keep || idx % step == 0 {
            plotted_indices.push((idx, must_keep));
        }
    }

    // SVG Swimlane Timeline
    let _ = writeln!(
        html,
        r#"  <h2>Deterministic Swimlane Timeline</h2>
  <div class="card">
    <div class="legend">
      <span><i class="dot" style="background:#818cf8"></i>DeliverMsg</span>
      <span><i class="dot" style="background:#10b981"></i>Commit</span>
      <span><i class="dot" style="background:#f59e0b"></i>PartitionOn</span>
      <span><i class="dot" style="background:#84cc16"></i>PartitionOff</span>
      <span><i class="dot" style="background:#ef4444"></i>NodeCrash</span>
      <span><i class="dot" style="background:#22d3ee"></i>NodeRestart</span>
      <span><i class="dot" style="background:#f43f5e"></i>Violation</span>
    </div>"#
    );
    if plotted_indices.len() < events.len() {
        let _ = writeln!(
            html,
            r#"    <div class="banner warn">SVG timeline downsampled: showing {} of {} events (1-in-{step} sampling; all faults and violations preserved).</div>"#,
            plotted_indices.len(),
            events.len()
        );
    }
    let _ = writeln!(
        html,
        r#"    <svg width="{svg_w}" height="{svg_h}" viewBox="0 0 {svg_w} {svg_h}" xmlns="http://www.w3.org/2000/svg">"#
    );

    // Time ticks
    for tick in 0..=4 {
        let x = left_pad + (plot_w * tick) / 4;
        let t_ms = (max_t as u128 * tick as u128) / 4_000_000u128;
        let _ = writeln!(
            html,
            r##"      <line x1="{x}" y1="{top_pad}" x2="{x}" y2="{}" stroke="#1f2937" stroke-dasharray="3,3"/>
      <text x="{x}" y="20" fill="#9ca3af" font-size="11" text-anchor="middle" font-family="ui-monospace,monospace">{t_ms}ms</text>"##,
            svg_h - 14
        );
    }

    // Node lanes
    let mut lane_y: BTreeMap<u32, usize> = BTreeMap::new();
    for (idx, &nid) in node_list.iter().enumerate() {
        let y = top_pad + idx * lane_h + lane_h / 2;
        lane_y.insert(nid, y);
        let lane_label = if nid == u32::MAX {
            "Cluster".to_string()
        } else {
            format!("Node {nid}")
        };
        let _ = writeln!(
            html,
            r##"      <line x1="{left_pad}" y1="{y}" x2="{}" y2="{y}" stroke="#374151" stroke-width="1.5"/>
      <text x="12" y="{}" fill="#e5e7eb" font-size="12" font-family="ui-monospace,monospace">{lane_label}</text>"##,
            left_pad + plot_w,
            y + 4
        );
    }

    for (idx, must_keep) in plotted_indices {
        let e = &events[idx];
        let x = left_pad + ((e.sim_time_ns as u128 * plot_w as u128) / (max_t as u128)) as usize;
        let lane_key = if e.is_cluster { u32::MAX } else { e.node_id };
        let y = lane_y
            .get(&lane_key)
            .copied()
            .unwrap_or(top_pad + lane_h / 2);
        let color = event_color(e.event_kind);
        let kname = trace_kind::name(e.event_kind);
        let tip = format!(
            "seq={} t={}ms node={} kind={} flags={} {}={}",
            e.seq_id,
            e.sim_time_ns / 1_000_000,
            e.node_id,
            kname,
            e.flags,
            if is_v2 { "payload" } else { "merkle" },
            e.detail_hex
        );
        let r = if e.event_kind == trace_kind::VIOLATION {
            7
        } else if must_keep {
            5
        } else {
            3
        };
        let _ = writeln!(
            html,
            r#"      <circle cx="{x}" cy="{y}" r="{r}" fill="{color}" opacity="0.92"><title>{}</title></circle>"#,
            escape_html(&tip)
        );
    }
    html.push_str("    </svg>\n  </div>\n");

    // 5-State Assertion Matrix & Guidance Scorecard
    let has_matrix = input
        .assertion_matrix
        .as_ref()
        .is_some_and(|m| !m.is_empty());
    if has_matrix
        || !input.sometimes_counts.is_empty()
        || !input.missing_sometimes.is_empty()
        || input.guidance.is_some()
    {
        html.push_str("  <h2>Property &amp; Guidance Scorecard</h2>\n  <div class=\"card\">\n");
        if let Some(ref matrix) = input.assertion_matrix
            && !matrix.is_empty()
        {
            let (ap, af, sr, su, uh) = matrix.counts_by_status();
            let _ = writeln!(
                html,
                r#"    <div class="legend"><span><span class="badge pass">ALWAYS PASSED</span> {ap}</span><span><span class="badge fail">ALWAYS FAILED</span> {af}</span><span><span class="badge pass">SOMETIMES REACHED</span> {sr}</span><span><span class="badge warn">SOMETIMES UNREACHED</span> {su}</span><span><span class="badge fail">UNREACHABLE HIT</span> {uh}</span></div>"#
            );
            html.push_str("    <table><thead><tr><th>Assertion</th><th>Pass</th><th>Fail</th><th>Status</th></tr></thead><tbody>\n");
            for entry in matrix.entries.values() {
                let (cls, lbl) = match entry.status {
                    AssertionStatus::AlwaysPassed => ("pass", "ALWAYS PASSED"),
                    AssertionStatus::AlwaysFailed => ("fail", "ALWAYS FAILED"),
                    AssertionStatus::SometimesReached => ("pass", "SOMETIMES REACHED"),
                    AssertionStatus::SometimesUnreached => ("warn", "SOMETIMES UNREACHED"),
                    AssertionStatus::UnreachableHit => ("fail", "UNREACHABLE HIT"),
                };
                let _ = writeln!(
                    html,
                    r#"      <tr><td><code>{}</code></td><td>{}</td><td>{}</td><td><span class="badge {cls}">{lbl}</span></td></tr>"#,
                    escape_html(&entry.id),
                    entry.pass_count,
                    entry.fail_count,
                );
            }
            html.push_str("    </tbody></table>\n");
        } else if !input.sometimes_counts.is_empty() || !input.missing_sometimes.is_empty() {
            html.push_str("    <table><thead><tr><th>Property (sometimes!)</th><th>Hits</th><th>Status</th></tr></thead><tbody>\n");
            let mut all_props: BTreeSet<&str> = BTreeSet::new();
            for k in input.sometimes_counts.keys() {
                all_props.insert(k.as_str());
            }
            for k in &input.missing_sometimes {
                all_props.insert(k.as_str());
            }
            for prop in all_props {
                let hits = input.sometimes_counts.get(prop).copied().unwrap_or(0);
                let (cls, lbl) = if hits > 0 {
                    ("pass", "REACHED")
                } else {
                    ("warn", "VACUOUS")
                };
                let _ = writeln!(
                    html,
                    r#"      <tr><td><code>{}</code></td><td>{hits}</td><td><span class="badge {cls}">{lbl}</span></td></tr>"#,
                    escape_html(prop)
                );
            }
            html.push_str("    </tbody></table>\n");
        }
        if let Some(ref g) = input.guidance
            && !g.best_by_id.is_empty()
        {
            html.push_str("    <table style=\"margin-top:14px\"><thead><tr><th>Guidance Assertion</th><th>Best Score</th><th>First Reached Step</th><th>Virtual Time (ms)</th></tr></thead><tbody>\n");
            for (id, best) in &g.best_by_id {
                let _ = writeln!(
                    html,
                    r#"      <tr><td><code>{}</code></td><td><code>{}</code></td><td>{}</td><td>{:.3}</td></tr>"#,
                    escape_html(id),
                    best.score,
                    best.step,
                    best.sim_time_ns.0 as f64 / 1_000_000.0
                );
            }
            html.push_str("    </tbody></table>\n");
        }
        html.push_str("  </div>\n");
    }

    // Event log table (filterable, capped at 300 rows)
    let detail_col = if is_v2 {
        "Payload Hash"
    } else {
        "State Merkle"
    };
    let _ = write!(
        html,
        r#"  <h2>Trace Event Ledger</h2>
  <div class="card">
    <div class="filter">Filter kind: <select id="kind-filter" onchange="filterRows(this.value)"><option value="ALL">All</option><option value="Violation">Violation</option><option value="NodeCrash">NodeCrash</option><option value="NodeRestart">NodeRestart</option><option value="PartitionOn">PartitionOn</option><option value="PartitionOff">PartitionOff</option><option value="Commit">Commit</option><option value="DeliverMsg">DeliverMsg</option><option value="GuestTrap">GuestTrap</option><option value="FuelExhausted">FuelExhausted</option><option value="Bailout1202">Bailout1202</option><option value="MsgDropped">MsgDropped</option><option value="StaleDropped">StaleDropped</option></select></div>
    <table id="ev-table"><thead><tr><th>Seq</th><th>Time (ms)</th><th>Node</th><th>Event</th><th>Flags</th><th>{detail_col}</th></tr></thead><tbody>
"#,
    );
    let mut ledger_indices: Vec<usize> = events
        .iter()
        .enumerate()
        .filter(|(_, e)| {
            matches!(
                e.event_kind,
                trace_kind::VIOLATION
                    | trace_kind::NODE_CRASH
                    | trace_kind::NODE_RESTART
                    | trace_kind::PARTITION_ON
                    | trace_kind::PARTITION_OFF
                    | trace_kind::GUEST_TRAP
                    | trace_kind::FUEL_EXHAUSTED
                    | trace_kind::BAILOUT_1202
                    | trace_kind::MSG_DROPPED
                    | trace_kind::STALE_DROPPED
            )
        })
        .map(|(idx, _)| idx)
        .collect();
    if ledger_indices.len() < 300 {
        let priority_set: BTreeSet<usize> = ledger_indices.iter().copied().collect();
        for idx in 0..events.len() {
            if ledger_indices.len() >= 300 {
                break;
            }
            if !priority_set.contains(&idx) {
                ledger_indices.push(idx);
            }
        }
    }
    ledger_indices.sort_unstable();
    for idx in ledger_indices {
        let e = &events[idx];
        let kname = trace_kind::name(e.event_kind);
        let _ = writeln!(
            html,
            r#"      <tr data-kind="{kname}"><td>{}</td><td>{:.3}</td><td>{}</td><td><span style="color:{}">{kname}</span></td><td>{}</td><td><code>{}</code></td></tr>"#,
            e.seq_id,
            e.sim_time_ns as f64 / 1_000_000.0,
            e.node_id,
            event_color(e.event_kind),
            e.flags,
            e.detail_hex
        );
    }
    html.push_str(
        r#"    </tbody></table>
  </div>
</div>
<script>
function filterRows(kind){
  document.querySelectorAll('#ev-table tbody tr').forEach(tr=>{
    tr.style.display = (kind==='ALL' || tr.dataset.kind===kind) ? '' : 'none';
  });
}
</script>
</body>
</html>
"#,
    );
    html
}

/// Writes a self-contained HTML + SVG audit report to `path`, returning bytes written.
pub fn export_html_report(path: &Path, input: &HtmlReportInput) -> Result<usize, DetError> {
    let html = render_html_report(input);
    std::fs::write(path, html.as_bytes())?;
    Ok(html.len())
}

/// Writes a self-contained HTML + SVG audit report from v2 [`TraceEntryV2`] records to `path`.
pub fn export_html_report_v2(
    path: &Path,
    input: &HtmlReportInput,
    entries_v2: &[TraceEntryV2],
) -> Result<usize, DetError> {
    let html = render_html_report_v2(input, entries_v2);
    std::fs::write(path, html.as_bytes())?;
    Ok(html.len())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn html_report_is_deterministic_and_contains_svg_and_scorecard() {
        let mut sometimes = BTreeMap::new();
        sometimes.insert("commit_recorded".to_string(), 14);
        let input = HtmlReportInput {
            title: "Raft 3-Node Split Brain".to_string(),
            seed: 42,
            status: ReportStatus::Failed("STALE_LEADER_SPLIT_BRAIN".to_string()),
            merkle_root: "abcdef0123456789".to_string(),
            replay_cmd: Some("detwasm replay min.detrepro".to_string()),
            entries: vec![
                TraceEntry {
                    sim_time_ns: 1_000_000,
                    seq_id: 0,
                    node_id: 0,
                    event_kind: trace_kind::PARTITION_ON,
                    flags: 1,
                    payload_ref: 0,
                    payload_hash: [0u8; 16],
                    state_merkle_root: [0x11; 32],
                },
                TraceEntry {
                    sim_time_ns: 5_000_000,
                    seq_id: 1,
                    node_id: 1,
                    event_kind: trace_kind::VIOLATION,
                    flags: 0,
                    payload_ref: 0,
                    payload_hash: [0u8; 16],
                    state_merkle_root: [0x22; 32],
                },
            ],
            sometimes_counts: sometimes,
            missing_sometimes: vec!["rare_recovery".to_string()],
            guidance: None,
            assertion_matrix: None,
        };
        let a = render_html_report(&input);
        let b = render_html_report(&input);
        assert_eq!(a, b);
        assert!(a.contains("<svg "));
        assert!(a.contains("STALE_LEADER_SPLIT_BRAIN"));
        assert!(a.contains("commit_recorded"));
        assert!(a.contains("VACUOUS"));
    }

    #[test]
    fn html_report_renders_five_state_assertion_matrix() {
        let mut matrix = AssertionMatrix::default();
        matrix.record_always("a_ok", true);
        matrix.record_always("a_fail", false);
        matrix.record_sometimes("s_hit", true);
        matrix.require_sometimes(&["s_miss"]);
        matrix.record_unreachable("u_hit");

        let input = HtmlReportInput {
            title: "5-State Matrix".to_string(),
            seed: 9,
            status: ReportStatus::Failed("ALWAYS_VIOLATION:a_fail".to_string()),
            merkle_root: "0123456789abcdef".to_string(),
            replay_cmd: None,
            entries: Vec::new(),
            sometimes_counts: BTreeMap::new(),
            missing_sometimes: Vec::new(),
            guidance: None,
            assertion_matrix: Some(matrix),
        };
        let html = render_html_report(&input);
        for badge in [
            "ALWAYS PASSED",
            "ALWAYS FAILED",
            "SOMETIMES REACHED",
            "SOMETIMES UNREACHED",
            "UNREACHABLE HIT",
        ] {
            assert!(html.contains(badge), "missing badge {badge}");
        }
    }

    #[test]
    fn e11_html_report_v2_and_downsampling_notice() {
        let mut entries_v2 = Vec::new();
        for i in 0..1300u64 {
            entries_v2.push(TraceEntryV2::new(
                i + 1,
                i,
                i * 1_000_000,
                0,
                70_000,
                10,
                trace_kind::TICK,
                0,
                0,
                [0u8; 16],
            ));
        }
        let input = HtmlReportInput {
            title: "V2 Downsample Test".into(),
            seed: 9,
            status: ReportStatus::Passed,
            merkle_root: "0000".into(),
            replay_cmd: None,
            entries: Vec::new(),
            sometimes_counts: BTreeMap::new(),
            missing_sometimes: Vec::new(),
            guidance: None,
            assertion_matrix: None,
        };
        let html = render_html_report_v2(&input, &entries_v2);
        assert!(
            html.contains("Node 70000"),
            "must render 32-bit v2 node IDs"
        );
        assert!(
            html.contains("SVG timeline downsampled:"),
            "must disclose SVG downsampling when events exceed 600 cap"
        );
    }
}
