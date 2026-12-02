"use client";

import { useMemo, useState, type FormEvent } from "react";
import {
  Activity,
  ArrowDownToLine,
  ArrowRight,
  ArrowUpRight,
  Check,
  CheckCircle2,
  ChevronDown,
  CircleAlert,
  Code2,
  Globe2,
  Info,
  Layers3,
  LoaderCircle,
  LockKeyhole,
  RefreshCw,
  Search,
  Shield,
  ShieldCheck,
  ShieldX,
  Sparkles,
  X,
} from "lucide-react";
import type { ScanResult, SecurityCheck } from "@/lib/types";

const statusLabels: Record<SecurityCheck["status"], string> = {
  pass: "Passed",
  warning: "Review",
  fail: "Failed",
  info: "Info",
  not_applicable: "N/A",
};

function prettyHost(value: string) {
  try {
    return new URL(value).hostname;
  } catch {
    return value;
  }
}

function StatusIcon({ status }: { status: SecurityCheck["status"] }) {
  if (status === "pass") return <CheckCircle2 size={17} />;
  if (status === "fail") return <ShieldX size={17} />;
  if (status === "not_applicable") return <Info size={17} />;
  return <CircleAlert size={17} />;
}

function ScoreRing({ score, grade }: { score: number; grade: string }) {
  const radius = 45;
  const circumference = 2 * Math.PI * radius;
  const offset = circumference - (score / 100) * circumference;
  return (
    <div className="score-ring-wrap" aria-label={`Security score ${score} out of 100, grade ${grade}`}>
      <svg className="score-ring" viewBox="0 0 112 112" role="img" aria-hidden="true">
        <circle className="score-track" cx="56" cy="56" r={radius} />
        <circle
          className="score-progress"
          cx="56"
          cy="56"
          r={radius}
          strokeDasharray={circumference}
          strokeDashoffset={offset}
        />
      </svg>
      <div className="score-ring-copy">
        <strong>{score}</strong>
        <span>out of 100</span>
      </div>
      <div className="grade-chip">{grade}</div>
    </div>
  );
}

function exportReport(result: ScanResult) {
  const blob = new Blob([JSON.stringify(result, null, 2)], { type: "application/json" });
  const href = URL.createObjectURL(blob);
  const anchor = document.createElement("a");
  anchor.href = href;
  anchor.download = `seculens-${prettyHost(result.finalUrl)}-${new Date(result.checkedAt).toISOString().slice(0, 10)}.json`;
  anchor.click();
  URL.revokeObjectURL(href);
}

export default function Home() {
  const [url, setUrl] = useState("");
  const [loading, setLoading] = useState(false);
  const [result, setResult] = useState<ScanResult | null>(null);
  const [error, setError] = useState("");
  const [expandedCheck, setExpandedCheck] = useState<string | null>(null);
  const [filter, setFilter] = useState("all");

  const counts = useMemo(() => {
    if (!result) return { pass: 0, warning: 0, fail: 0, na: 0 };
    return result.checks.reduce(
      (acc, check) => {
        if (check.status === "pass") acc.pass += 1;
        if (check.status === "warning") acc.warning += 1;
        if (check.status === "fail") acc.fail += 1;
        if (check.status === "not_applicable") acc.na += 1;
        return acc;
      },
      { pass: 0, warning: 0, fail: 0, na: 0 },
    );
  }, [result]);

  const visibleChecks = useMemo(() => {
    if (!result) return [];
    if (filter === "all") return result.checks;
    return result.checks.filter((check) => check.status === filter);
  }, [filter, result]);

  async function runScan(event?: FormEvent<HTMLFormElement>) {
    event?.preventDefault();
    if (!url.trim() || loading) return;
    setLoading(true);
    setError("");
    setResult(null);
    setExpandedCheck(null);
    setFilter("all");
    try {
      const response = await fetch("/api/scan", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ url }),
      });
      const payload = await response.json();
      if (!response.ok) throw new Error(payload.error || "The scan could not be completed.");
      setResult(payload as ScanResult);
    } catch (caught) {
      setError(caught instanceof Error ? caught.message : "Something went wrong. Please try again.");
    } finally {
      setLoading(false);
    }
  }

  return (
    <main className="app-shell">
      <header className="topbar">
        <a className="brand" href="#top" aria-label="SecuLens home">
          <span className="brand-mark"><ShieldCheck size={20} strokeWidth={2.3} /></span>
          <span>secu<span>lens</span></span>
          <span className="brand-beta">BETA</span>
        </a>
        <nav className="topnav" aria-label="Main navigation">
          <a className="nav-link active" href="#scanner">Scanner</a>
          <a className="nav-link" href="#how-it-works">How it works</a>
        </nav>
        <div className="topbar-right">
          <span className="safe-pill"><span className="pulse-dot" /> Passive scan only</span>
          <a className="github-link" href="https://github.com" target="_blank" rel="noreferrer" aria-label="GitHub"><Code2 size={18} /></a>
        </div>
      </header>

      <section className="hero" id="top">
        <div className="hero-grid" />
        <div className="hero-content">
          <div className="eyebrow"><span className="eyebrow-line" /> WEBSITE SECURITY, MADE CLEAR</div>
          <h1>See your website<br /><span>through a security lens.</span></h1>
          <p className="hero-subtitle">A quick health check for the security headers protecting your website. Spot gaps, understand the risk, and know what to fix.</p>
          <div className="hero-points">
            <span><Check size={14} /> No account needed</span>
            <span><Check size={14} /> Results in seconds</span>
            <span><Check size={14} /> Safe, passive checks</span>
          </div>
        </div>
        <div className="hero-art" aria-hidden="true">
          <div className="orbit orbit-one" />
          <div className="orbit orbit-two" />
          <div className="orbit orbit-three" />
          <div className="shield-glow"><ShieldCheck size={92} strokeWidth={1.15} /></div>
          <div className="float-card float-card-top"><span className="float-icon green"><LockKeyhole size={15} /></span><span><b>HTTPS</b><small>Connection secure</small></span><CheckCircle2 className="float-check" size={17} /></div>
          <div className="float-card float-card-bottom"><span className="float-icon violet"><Activity size={15} /></span><span><b>Header analysis</b><small>9 checks available</small></span><Sparkles className="float-spark" size={17} /></div>
        </div>
      </section>

      <section className="scanner-section" id="scanner">
        <div className="section-heading">
          <div>
            <div className="section-kicker">START A SECURITY CHECK</div>
            <h2>Scan a website</h2>
            <p>Enter a public domain to inspect its HTTP response security headers.</p>
          </div>
          <div className="scan-counter"><Globe2 size={16} /><span>Public websites only</span></div>
        </div>

        <form className="scan-form" onSubmit={runScan}>
          <div className="input-icon"><Globe2 size={19} /></div>
          <input
            value={url}
            onChange={(event) => setUrl(event.target.value)}
            type="text"
            inputMode="url"
            autoComplete="url"
            placeholder="Enter website URL  e.g. https://example.com"
            aria-label="Website URL"
            maxLength={2048}
          />
          {url && <button className="clear-input" type="button" onClick={() => setUrl("")} aria-label="Clear URL"><X size={16} /></button>}
          <button className="scan-button" type="submit" disabled={loading || !url.trim()}>
            {loading ? <><LoaderCircle className="spin" size={17} /> Scanning</> : <><Search size={17} /> Analyze website <ArrowRight size={16} /></>}
          </button>
        </form>
        <div className="form-footnote"><LockKeyhole size={13} /> Only response headers are inspected. Page content is not downloaded.</div>

        {error && <div className="error-banner" role="alert"><CircleAlert size={18} /><div><strong>We couldn't scan this website</strong><span>{error}</span></div><button type="button" onClick={() => setError("")} aria-label="Dismiss error"><X size={17} /></button></div>}

        {loading && <div className="loading-panel"><div className="loading-orbit"><Search size={22} /></div><strong>Inspecting security headers…</strong><span>Resolving the domain, following safe redirects, and checking browser protections.</span><div className="loading-bar"><i /></div></div>}

        {result && !loading && (
          <div className="results-area" aria-live="polite">
            <div className="results-topline">
              <div className="result-site"><span className="result-site-icon"><Globe2 size={17} /></span><div><strong>{prettyHost(result.finalUrl)}</strong><span>Scanned {new Date(result.checkedAt).toLocaleString()}</span></div><span className="live-tag"><span /> COMPLETE</span></div>
              <div className="result-actions">
                <button className="secondary-button" type="button" onClick={() => exportReport(result)}><ArrowDownToLine size={15} /> Export JSON</button>
                <button className="icon-button" type="button" onClick={() => { setResult(null); setUrl(result.requestedUrl); }} aria-label="Start another scan"><RefreshCw size={16} /></button>
              </div>
            </div>

            <div className="overview-grid">
              <div className="score-card">
                <div className="card-label"><Shield size={15} /> SECURITY SCORE</div>
                <div className="score-content"><ScoreRing score={result.score} grade={result.grade} /><div className="score-description"><h3>{result.score >= 90 ? "Looking strong" : result.score >= 75 ? "Good foundation" : result.score >= 55 ? "Room to improve" : "Needs attention"}</h3><p>{result.score >= 90 ? "Your site has a solid set of baseline browser protections." : "Review the findings below and apply the recommended fixes to strengthen your site."}</p><span className="score-note">Based on {result.checks.filter((item) => item.status !== "not_applicable").length} evaluated checks</span></div></div>
              </div>
              <div className="metric-card"><div className="card-label"><Layers3 size={15} /> CHECK SUMMARY</div><div className="metric-list"><div><span className="metric-dot pass" /><span>Passed</span><strong>{counts.pass}</strong></div><div><span className="metric-dot warning" /><span>Needs review</span><strong>{counts.warning}</strong></div><div><span className="metric-dot fail" /><span>Failed</span><strong>{counts.fail}</strong></div><div><span className="metric-dot na" /><span>Not applicable</span><strong>{counts.na}</strong></div></div></div>
              <div className="metric-card scan-meta-card"><div className="card-label"><Activity size={15} /> SCAN DETAILS</div><div className="meta-list"><div><span>HTTP response</span><strong className={result.statusCode >= 200 && result.statusCode < 400 ? "text-good" : "text-warn"}>{result.statusCode} {result.statusText}</strong></div><div><span>Connection</span><strong className={result.protocol === "https:" ? "text-good" : "text-warn"}>{result.protocol.replace(":", "").toUpperCase()}</strong></div><div><span>Scan duration</span><strong>{(result.durationMs / 1000).toFixed(2)}s</strong></div><div><span>Redirects followed</span><strong>{result.redirects}</strong></div></div></div>
            </div>

            <div className="checks-panel">
              <div className="checks-header"><div><div className="card-label"><ShieldCheck size={15} /> SECURITY FINDINGS</div><h3>Header analysis</h3><p>Expand any check to see what was found and how to improve it.</p></div><div className="filter-control"><span>Show</span><div className="select-wrap"><select value={filter} onChange={(event) => setFilter(event.target.value)} aria-label="Filter security checks"><option value="all">All checks</option><option value="fail">Failed</option><option value="warning">Needs review</option><option value="pass">Passed</option><option value="not_applicable">Not applicable</option></select><ChevronDown size={14} /></div></div></div>
              <div className="check-list">
                {visibleChecks.length === 0 ? <div className="empty-filter">No checks match this filter.</div> : visibleChecks.map((check) => (
                  <div className={`check-row ${expandedCheck === check.id ? "expanded" : ""}`} key={check.id}>
                    <button className="check-main" type="button" onClick={() => setExpandedCheck(expandedCheck === check.id ? null : check.id)} aria-expanded={expandedCheck === check.id}>
                      <span className={`check-status-icon ${check.status}`}><StatusIcon status={check.status} /></span>
                      <span className="check-title"><strong>{check.name}</strong><small>{check.category}</small></span>
                      <span className={`status-label ${check.status}`}>{statusLabels[check.status]}</span>
                      <span className={`check-chevron ${expandedCheck === check.id ? "open" : ""}`}><ChevronDown size={17} /></span>
                    </button>
                    {expandedCheck === check.id && <div className="check-detail"><p>{check.summary}</p><div className="evidence-box"><span>DETECTED</span><code>{check.evidence}</code></div><div className="recommendation"><span><Sparkles size={14} /> RECOMMENDATION</span><p>{check.recommendation}</p></div></div>}
                  </div>
                ))}
              </div>
              <div className="checks-footer"><Info size={14} /><span>Header presence is a baseline signal, not proof that a site is secure. Review policy values and application behavior before making changes.</span></div>
            </div>
          </div>
        )}
      </section>

      {!result && !loading && (
        <section className="features-section" id="how-it-works">
          <div className="feature-intro"><div className="section-kicker">A CLEARER SECURITY PICTURE</div><h2>Simple checks.<br /><span>Actionable answers.</span></h2><p>SecuLens focuses on the browser-facing headers that help reduce common web risks. No noisy exploit attempts or confusing jargon.</p></div>
          <div className="feature-grid">
            <article className="feature-card"><span className="feature-icon blue"><ShieldCheck size={19} /></span><h3>Browser protections</h3><p>Check CSP, content-type sniffing, and clickjacking protections.</p></article>
            <article className="feature-card"><span className="feature-icon green"><LockKeyhole size={19} /></span><h3>Transport security</h3><p>Review HTTPS usage and Strict-Transport-Security configuration.</p></article>
            <article className="feature-card"><span className="feature-icon violet"><Globe2 size={19} /></span><h3>Privacy & isolation</h3><p>Inspect referrer, permissions, and cross-origin policies.</p></article>
          </div>
        </section>
      )}

      <section className="disclaimer"><div className="disclaimer-icon"><Info size={17} /></div><div><strong>Know what this scanner does — and doesn't do.</strong><p>SecuLens performs a passive check of HTTP response headers on public websites. It does not perform penetration testing, crawl pages, test authentication, or verify application vulnerabilities. Only scan domains you own or are authorized to assess.</p></div></section>

      <footer className="footer"><a className="brand footer-brand" href="#top"><span className="brand-mark"><ShieldCheck size={17} /></span><span>secu<span>lens</span></span></a><span>Built for a safer web <span className="footer-dot">·</span> Passive checks only</span><a href="#scanner" className="back-top">Back to scanner <ArrowUpRight size={14} /></a></footer>
    </main>
  );
}
