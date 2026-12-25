package report

import (
	"bytes"
	"cmp"
	"html/template"
	"strings"

	"github.com/walidkhaddoum/hoptruth/internal/model"
)

var reportHTMLTmpl = template.Must(template.New("hoptruth-report").Parse(`<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>hoptruth Security Report</title>
<style>:root{--bg:#0f172a;--card:#1e293b;--fg:#e2e8f0;--muted:#94a3b8;--bd:#334155;--crit:#ef4444;--high:#f97316;--med:#eab308;--low:#38bdf8;--info:#94a3b8}*{box-sizing:border-box}body{margin:0;padding:24px;font-family:ui-sans-serif,system-ui,sans-serif;background:var(--bg);color:var(--fg);line-height:1.5}.wrap{max-width:1100px;margin:0 auto}header,.card{background:var(--card);border:1px solid var(--bd);border-radius:8px;padding:16px 18px;margin-bottom:14px}h1{margin:0 0 6px;font-size:1.3rem}.meta{color:var(--muted);font-size:.9rem}.badges{display:flex;flex-wrap:wrap;gap:8px;margin-top:10px}.badge{padding:3px 10px;border-radius:999px;font-size:.82rem;font-weight:700;background:#0b1220;border:1px solid var(--bd)}.sev-CRITICAL{color:var(--crit);border-color:var(--crit)}.sev-HIGH{color:var(--high);border-color:var(--high)}.sev-MEDIUM{color:var(--med);border-color:var(--med)}.sev-LOW{color:var(--low);border-color:var(--low)}.sev-INFO{color:var(--info);border-color:var(--info)}.card{border-left-width:4px}.card-head{display:flex;align-items:center;gap:8px;flex-wrap:wrap;margin-bottom:8px}.title{font-weight:700}.kv{margin:5px 0;font-size:.92rem}.k{color:var(--muted);font-weight:600}pre{background:#0b1220;border:1px solid var(--bd);border-radius:6px;padding:10px;overflow-x:auto;font-size:.85rem;margin:6px 0 0}table{width:100%;border-collapse:collapse;background:var(--card);border:1px solid var(--bd);font-size:.88rem}th,td{padding:8px 10px;border-bottom:1px solid var(--bd);text-align:left}th{color:var(--muted);background:#0b1220}</style>
</head><body><div class="wrap">
<header><h1>hoptruth v{{.Version}} Reachability &amp; L7 Topology Report</h1>
  <div class="meta">Generated: {{.Report.GeneratedAt}} | Mode: {{.Report.SourceMode}} | Solve: {{.Report.Stats.SolveDurationMS}}ms | Bridges: {{.Report.Stats.Bridges}} | Sockets: {{.Report.Stats.Sockets}} | Containers: {{.Report.Stats.Containers}} | Rules: {{.Report.Stats.RulesEvaluated}}</div>
  <div class="badges"><span class="badge sev-CRITICAL">CRITICAL: {{.Report.Stats.CriticalCount}}</span><span class="badge sev-HIGH">HIGH: {{.Report.Stats.HighCount}}</span><span class="badge sev-MEDIUM">MEDIUM: {{.Report.Stats.MediumCount}}</span><span class="badge sev-LOW">LOW: {{.Report.Stats.LowCount}}</span><span class="badge sev-INFO">INFO: {{.Report.Stats.InfoCount}}</span></div>
</header>
{{if not .Report.Findings}}<div class="card"><div class="title">No reachability or L7 desync findings detected.</div></div>{{end}}
{{range .Report.Findings}}<section class="card sev-{{.Severity}}">
  <div class="card-head"><span class="badge sev-{{.Severity}}">{{.Severity}}</span><span class="badge">{{.RuleID}}</span><span class="title">{{.Title}}</span></div>
  <div class="kv"><span class="k">ID:</span> {{.ID}} | <span class="k">Target:</span> {{.Target}}{{if .SrcScope}} | <span class="k">Source:</span> {{.SrcScope}}{{end}}</div>
  {{if .Path}}{{if .Path.Summary}}<div class="kv"><span class="k">Path:</span> {{.Path.Summary}}</div>{{end}}{{end}}
  {{if .ProbeResult}}<div class="kv"><span class="k">Probe #{{.ProbeResult.ProbeID}} ({{.ProbeResult.ProbeName}}):</span> {{.ProbeResult.Evidence}}</div>{{end}}
  {{if .BlastRadius}}<div class="kv"><span class="k">Blast Radius:</span> {{.BlastRadius}}</div>{{end}}
  {{if .Remediation}}<div class="kv"><span class="k">Fix:</span> {{.Remediation}}</div>{{end}}
  {{if .SnippetFirewall}}<pre><code>{{.SnippetFirewall}}</code></pre>{{end}}{{if .SnippetCompose}}<pre><code>{{.SnippetCompose}}</code></pre>{{end}}
</section>{{end}}
{{if .Report.Probes}}<h2>L7 Differential Probes</h2><table><thead><tr><th>#</th><th>Probe</th><th>Service</th><th>Router</th><th>Proxy</th><th>Direct</th><th>Bypass</th><th>Status</th></tr></thead><tbody>
{{range .Report.Probes}}<tr><td>{{.ProbeID}}</td><td>{{.ProbeName}}</td><td>{{.ServiceName}}</td><td>{{.RouterName}}</td><td>{{.ProxyStatus}}</td><td>{{.DirectStatus}}</td><td>{{.BypassDetected}}</td><td>{{if .Error}}{{.Error}}{{else if .BaselineFiltered}}baseline-filtered{{else}}ok{{end}}</td></tr>{{end}}
</tbody></table>{{end}}
</div></body></html>`))

type htmlView struct {
	Version string
	Report  *model.Report
}

// RenderHTML renders rep as a self-contained, zero-CDN HTML document using strict html/template escaping.
func RenderHTML(rep *model.Report) ([]byte, error) {
	var buf bytes.Buffer
	if err := reportHTMLTmpl.Execute(&buf, htmlView{Version: strings.TrimSpace(cmp.Or(rep.ToolVersion, "0.1.0")), Report: rep}); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// WriteHTML writes the self-contained HTML report to path, rejecting symlink targets.
func WriteHTML(path string, rep *model.Report) error {
	b, err := RenderHTML(rep)
	if err != nil {
		return err
	}
	return WriteFileNoSymlink(path, b)
}
