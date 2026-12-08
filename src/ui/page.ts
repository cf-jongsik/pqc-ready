import { renderClientScript } from "./client-script";
import { renderUiStyles } from "./styles";

export function renderHtmlPage(cspNonce: string): string {
	return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>PQC Ready — Website Quantum &amp; Chrome 2027 Safety Check</title>
  <style nonce="${cspNonce}">${renderUiStyles()}</style>
</head>
<body data-has-report="false">
  <div class="container">
    <header class="landing-hero">
      <div class="brand-eyebrow">
        <span class="brand-dot" aria-hidden="true"></span>
        <span>Quantum &amp; Chrome 2027 Safety Check</span>
      </div>
      <h1>Is this website ready for Quantum Security?</h1>
      <p class="landing-subtitle">
        Enter any website address below for an instant, plain-English safety report.
      </p>
    </header>

    <div class="search-shell">
      <div class="search-box">
        <form id="checkForm">
          <input
            id="hostInput"
            type="text"
            placeholder="e.g. example.com or https://google.com"
            autocomplete="off"
            spellcheck="false"
            aria-label="Website address"
            required
          />
          <button id="submitBtn" class="primary" type="submit">Check Website</button>
        </form>
      </div>
      <div class="examples-row">
        <span>Try:</span>
        <button type="button" class="chip-btn" data-host="letsencrypt.org">letsencrypt.org</button>
        <button type="button" class="chip-btn" data-host="google.com">google.com</button>
        <button type="button" class="chip-btn" data-host="https://github.com">github.com</button>
        <button type="button" class="chip-btn" data-host="amazon.com">amazon.com</button>
      </div>
    </div>

    <!-- Simple Friendly Loading Indicator -->
    <div id="loadingPanel" class="loading-panel" hidden>
      <div class="loading-head">
        <span class="spinner" aria-hidden="true"></span>
        <span id="loadingTarget">Checking website...</span>
      </div>
      <div class="shimmer-bar"><div class="shimmer-fill"></div></div>
    </div>

    <div id="errorBox" class="alert-box err" role="alert" hidden></div>
    <div id="modeNoteBox" class="alert-box info" hidden></div>

    <!-- Main Report Container -->
    <div id="reportRoot" hidden>
      <!-- Plain-English Hero Verdict -->
      <div id="heroCard" class="hero-card">
        <div class="hero-top">
          <div>
            <div id="heroHost" class="hero-host"></div>
            <h2 id="heroTitle" class="hero-title"></h2>
          </div>
          <div class="meta-pills">
            <button id="rescanBtn" type="button" class="ghost-btn">Rescan</button>
            <button id="copyLinkBtn" type="button" class="ghost-btn">Share</button>
          </div>
        </div>
        <p id="heroSummary" class="hero-summary"></p>
      </div>

      <!-- Progressive-Disclosure Tabs -->
      <nav id="tabBar" class="tab-nav" role="tablist" aria-label="Report views">
        <button
          id="tab-overview"
          type="button"
          class="tab-btn"
          role="tab"
          data-tab="overview"
          aria-selected="true"
          aria-controls="panel-overview"
        >
          <span>Summary</span>
        </button>
        <button
          id="tab-visual"
          type="button"
          class="tab-btn"
          role="tab"
          data-tab="visual"
          aria-selected="false"
          aria-controls="panel-visual"
          tabindex="-1"
        >
          <span>Timeline &amp; Map</span>
        </button>
        <button
          id="tab-technical"
          type="button"
          class="tab-btn"
          role="tab"
          data-tab="technical"
          aria-selected="false"
          aria-controls="panel-technical"
          tabindex="-1"
        >
          <span>Technical Details</span>
        </button>
        <button
          id="tab-chain"
          type="button"
          class="tab-btn"
          role="tab"
          data-tab="chain"
          aria-selected="false"
          aria-controls="panel-chain"
          tabindex="-1"
        >
          <span>Certificates</span>
          <span id="chainCountPill" class="tab-pill">0</span>
        </button>
        <button
          id="tab-raw"
          type="button"
          class="tab-btn"
          role="tab"
          data-tab="raw"
          aria-selected="false"
          aria-controls="panel-raw"
          tabindex="-1"
        >
          <span>Raw &amp; JSON</span>
        </button>
      </nav>

      <!-- TAB 1: Beginner-Friendly Visual Summary (Zero Jargon!) -->
      <div id="panel-overview" class="tab-panel" role="tabpanel" data-panel="overview" aria-labelledby="tab-overview">
        <div class="charts-grid">
          <section class="chart-card">
            <h3 class="chart-title">Overall Readiness Score</h3>
            <div class="chart-body">
              <div id="donutSvgBox" class="svg-wrap"></div>
              <div id="donutLegend" class="chart-legend"></div>
            </div>
          </section>

          <section class="chart-card">
            <h3 class="chart-title">Certificate Chain Health</h3>
            <div class="chart-body">
              <div id="pieSvgBox" class="svg-wrap"></div>
              <div id="pieLegend" class="chart-legend"></div>
            </div>
          </section>
        </div>

        <!-- 4 Simple Yes/No Checklist Rows -->
        <div id="simpleChecks" class="simple-checks"></div>

        <!-- 1 Simple Plain-English Bottom Line -->
        <div class="takeaway-box">
          <div>
            <div class="takeaway-label">Bottom Line</div>
            <p id="takeawayText" class="takeaway-text"></p>
          </div>
          <div class="meta-pills">
            <button type="button" class="ghost-btn" data-jump-tab="visual">View Trust Map &amp; 2027 Timeline →</button>
            <button type="button" class="ghost-btn" data-jump-tab="technical">Technical Proof →</button>
          </div>
        </div>
      </div>

      <!-- TAB 2: Visual Connection Map & Chrome 2027 Timeline -->
      <div id="panel-visual" class="tab-panel" role="tabpanel" data-panel="visual" aria-labelledby="tab-visual" hidden>
        <section class="visual-panel">
          <div class="panel-head">
            <h3 class="card-title">Connection &amp; Trust Map</h3>
            <span class="badge neutral">Click any certificate to inspect</span>
          </div>
          <p class="panel-sub">How a visitor's browser encrypts traffic and verifies this website's identity step by step.</p>
          <div id="flowTrack" class="flow-track"></div>
        </section>

        <section class="visual-panel">
          <div class="panel-head">
            <h3 class="card-title">Certificate Expiry vs. Chrome 2027 &amp; Quantum Deadlines</h3>
            <a class="ext-link" href="https://blog.google/security/keeping-https-connections-safe-in-chrome/" target="_blank" rel="noopener noreferrer">Chrome Announcement ↗</a>
          </div>
          <p class="panel-sub">Compares when the current certificate expires against Chrome's March 15, 2027 cutoff and 2027–2029 quantum milestones.</p>
          <div id="timelineSvgBox" class="timeline-svg-box"></div>
        </section>
      </div>

      <!-- TAB 3: Technical Deep Dive & Engineering Recommendations -->
      <div id="panel-technical" class="tab-panel" role="tabpanel" data-panel="technical" aria-labelledby="tab-technical" hidden>
        <h3 class="section-title">Standards &amp; Policy Compliance Matrix</h3>
        <div id="complianceMatrix" class="matrix-grid"></div>

        <div class="grid-2">
          <section class="card">
            <div class="card-header">
              <h3 class="card-title">TLS Handshake &amp; Cryptographic Parameters</h3>
              <span class="badge neutral">RFC 8446 / RFC 10024</span>
            </div>
            <div id="techTlsKv" class="kv-list"></div>
          </section>

          <section class="card">
            <div class="card-header">
              <h3 class="card-title">DNS, Edge Routing &amp; Transport Signals</h3>
              <span class="badge neutral">DoH + RFC 9460 SVCB</span>
            </div>
            <div id="techDnsKv" class="kv-list"></div>
          </section>
        </div>

        <h3 class="section-title">Engineering Recommendations</h3>
        <div id="recList" class="rec-list"></div>
      </div>

      <!-- TAB 4: Full X.509 & MTC Certificate Chain -->
      <div id="panel-chain" class="tab-panel" role="tabpanel" data-panel="chain" aria-labelledby="tab-chain" hidden>
        <div id="chainList" class="chain-list"></div>
      </div>

      <!-- TAB 5: Raw OpenSSL, cURL & JSON -->
      <div id="panel-raw" class="tab-panel" role="tabpanel" data-panel="raw" aria-labelledby="tab-raw" hidden>
        <div class="raw-block">
          <div class="raw-head">
            <h3 class="raw-title">API cURL Command</h3>
            <button id="copyCurlBtn" type="button" class="ghost-btn">Copy Command</button>
          </div>
          <pre id="rawCurl"></pre>
        </div>

        <div class="raw-block">
          <div class="raw-head">
            <h3 class="raw-title">OpenSSL-Style Chain Output</h3>
            <button id="copyOpenSslBtn" type="button" class="ghost-btn">Copy OpenSSL Text</button>
          </div>
          <pre id="rawOpenSsl"></pre>
        </div>

        <div class="raw-block">
          <div class="raw-head">
            <h3 class="raw-title">Full JSON Report Payload</h3>
            <button id="copyJsonBtn" type="button" class="ghost-btn">Copy JSON</button>
          </div>
          <pre id="rawJson"></pre>
        </div>
      </div>
    </div>
  </div>

  <script nonce="${cspNonce}">${renderClientScript()}</script>
</body>
</html>`;
}
