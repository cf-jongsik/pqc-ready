export function renderUiStyles(): string {
	return `
    :root {
      --bg: #080c14;
      --bg-elev: #0f1624;
      --panel: rgba(18, 25, 39, 0.88);
      --panel-solid: #121927;
      --panel-alt: #182235;
      --border: #25334d;
      --border-subtle: rgba(148, 163, 184, 0.14);
      --text: #eef2f7;
      --muted: #96a7be;
      --accent: #3b82f6;
      --emerald: #10b981;
      --emerald-soft: rgba(16, 185, 129, 0.14);
      --emerald-text: #6ee7b7;
      --blue: #3b82f6;
      --blue-soft: rgba(59, 130, 246, 0.14);
      --blue-text: #93c5fd;
      --amber: #f59e0b;
      --amber-soft: rgba(245, 158, 11, 0.14);
      --amber-text: #fcd34d;
      --coral: #ef4444;
      --coral-soft: rgba(239, 68, 68, 0.14);
      --coral-text: #fca5a5;
      --violet: #8b5cf6;
      --violet-soft: rgba(139, 92, 246, 0.15);
      --violet-text: #c4b5fd;
      --glow-color: rgba(59, 130, 246, 0.18);
    }

    body[data-tone="ok"] { --glow-color: rgba(16, 185, 129, 0.22); }
    body[data-tone="info"] { --glow-color: rgba(59, 130, 246, 0.22); }
    body[data-tone="warn"] { --glow-color: rgba(245, 158, 11, 0.20); }
    body[data-tone="err"] { --glow-color: rgba(239, 68, 68, 0.22); }

    * { box-sizing: border-box; }
    [hidden] { display: none !important; }

    body {
      margin: 0;
      min-height: 100vh;
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Inter, sans-serif;
      background-color: var(--bg);
      background-image:
        radial-gradient(ellipse 80% 420px at 50% -80px, var(--glow-color), transparent 72%),
        radial-gradient(circle at 88% 12%, rgba(139, 92, 246, 0.07), transparent 40%);
      color: var(--text);
      line-height: 1.55;
      transition: background-image 0.4s ease;
    }

    .container {
      max-width: 1020px;
      margin: 0 auto;
      padding: 40px 20px 72px;
      transition: padding-top 0.25s ease;
    }

    /* Clean, Airy Landing Mode (centered & calm before first scan) */
    body[data-has-report="false"] .container {
      padding-top: 11vh;
    }
    .landing-hero {
      max-width: 680px;
      margin: 0 auto 24px;
      text-align: center;
      transition: max-width 0.25s ease;
    }
    body[data-has-report="true"] .landing-hero {
      max-width: 100%;
      text-align: left;
      margin-bottom: 18px;
    }
    body[data-has-report="true"] .landing-subtitle {
      display: none;
    }
    body[data-has-report="true"] h1 {
      font-size: 1.45rem;
      margin-bottom: 0;
    }

    .brand-eyebrow {
      display: inline-flex;
      align-items: center;
      gap: 8px;
      padding: 4px 12px;
      border-radius: 999px;
      background: var(--blue-soft);
      border: 1px solid rgba(59, 130, 246, 0.32);
      color: var(--blue-text);
      font-size: 0.76rem;
      font-weight: 600;
      letter-spacing: 0.02em;
      margin-bottom: 14px;
    }
    body[data-has-report="true"] .brand-eyebrow {
      margin-bottom: 8px;
    }
    .brand-dot {
      width: 7px;
      height: 7px;
      border-radius: 50%;
      background: var(--emerald);
      box-shadow: 0 0 8px var(--emerald);
    }
    h1 {
      font-size: 2.15rem;
      font-weight: 800;
      margin: 0 0 10px;
      letter-spacing: -0.025em;
      line-height: 1.2;
    }
    @media (max-width: 560px) {
      h1 { font-size: 1.65rem; }
      body[data-has-report="false"] .container { padding-top: 6vh; }
    }
    .landing-subtitle {
      color: var(--muted);
      font-size: 1.04rem;
      margin: 0 auto;
      max-width: 540px;
    }
    a.ext-link {
      color: var(--blue-text);
      text-decoration: none;
    }
    a.ext-link:hover { text-decoration: underline; }

    /* Search Bar */
    .search-shell {
      max-width: 680px;
      margin: 0 auto 22px;
      transition: max-width 0.25s ease;
    }
    body[data-has-report="true"] .search-shell {
      max-width: 100%;
      margin-bottom: 18px;
    }
    .search-box {
      background: var(--panel);
      backdrop-filter: blur(12px);
      border: 1px solid var(--border);
      border-radius: 16px;
      padding: 12px;
      box-shadow: 0 14px 36px rgba(0, 0, 0, 0.3);
    }
    form {
      display: flex;
      gap: 10px;
      flex-wrap: wrap;
    }
    input[type="text"] {
      flex: 1 1 280px;
      padding: 13px 16px;
      font-size: 1.02rem;
      border-radius: 11px;
      border: 1px solid transparent;
      background: #090e18;
      color: var(--text);
      outline: none;
      transition: border-color 0.15s, box-shadow 0.15s;
    }
    input[type="text"]:focus {
      border-color: var(--accent);
      box-shadow: 0 0 0 3px rgba(59, 130, 246, 0.22);
    }
    button.primary {
      padding: 13px 24px;
      font-size: 0.98rem;
      font-weight: 700;
      border-radius: 11px;
      border: none;
      background: linear-gradient(135deg, #3b82f6, #2563eb);
      color: #fff;
      cursor: pointer;
      box-shadow: 0 4px 14px rgba(37, 99, 235, 0.35);
      transition: transform 0.12s, filter 0.15s;
    }
    button.primary:hover:not(:disabled) { filter: brightness(1.08); transform: translateY(-1px); }
    button.primary:disabled { opacity: 0.65; cursor: wait; transform: none; }

    .examples-row {
      display: flex;
      align-items: center;
      justify-content: center;
      gap: 7px;
      flex-wrap: wrap;
      margin-top: 12px;
      font-size: 0.84rem;
      color: var(--muted);
    }
    body[data-has-report="true"] .examples-row {
      justify-content: flex-start;
      margin-top: 10px;
    }
    .chip-btn, .ghost-btn {
      background: rgba(24, 34, 53, 0.75);
      border: 1px solid var(--border);
      color: #dbe4f0;
      border-radius: 999px;
      padding: 4px 12px;
      font-size: 0.8rem;
      font-weight: 500;
      cursor: pointer;
      transition: border-color 0.15s, color 0.15s, background 0.15s;
    }
    .chip-btn:hover, .ghost-btn:hover {
      border-color: var(--accent);
      color: var(--blue-text);
      background: rgba(59, 130, 246, 0.12);
    }

    /* Simple Friendly Loading Card */
    .loading-panel {
      max-width: 680px;
      margin: 0 auto 20px;
      background: var(--panel);
      border: 1px solid var(--border);
      border-radius: 14px;
      padding: 18px 22px;
    }
    body[data-has-report="true"] .loading-panel {
      max-width: 100%;
    }
    .loading-head {
      display: flex;
      align-items: center;
      gap: 12px;
      font-weight: 600;
      font-size: 0.96rem;
      margin-bottom: 10px;
    }
    .spinner {
      width: 18px;
      height: 18px;
      border-radius: 50%;
      border: 2.5px solid rgba(59, 130, 246, 0.25);
      border-top-color: var(--accent);
      animation: spin 0.75s linear infinite;
    }
    .shimmer-bar {
      height: 5px;
      border-radius: 999px;
      background: var(--panel-alt);
      overflow: hidden;
    }
    .shimmer-fill {
      width: 45%;
      height: 100%;
      border-radius: 999px;
      background: linear-gradient(90deg, var(--accent), var(--emerald), var(--violet));
      animation: slideBar 1.25s ease-in-out infinite;
    }

    /* Alerts */
    .alert-box {
      max-width: 680px;
      margin: 0 auto 16px;
      padding: 14px 18px;
      border-radius: 12px;
      font-size: 0.92rem;
    }
    body[data-has-report="true"] .alert-box { max-width: 100%; }
    .alert-box.err { background: var(--coral-soft); border: 1px solid var(--coral); color: var(--coral-text); }
    .alert-box.info { background: var(--blue-soft); border: 1px solid var(--blue); color: var(--blue-text); }

    /* Hero Verdict Banner */
    .hero-card {
      border-radius: 16px;
      padding: 20px 24px;
      margin-bottom: 16px;
      border: 1px solid var(--border);
      background: var(--panel);
      box-shadow: 0 10px 28px rgba(0, 0, 0, 0.24);
    }
    .hero-card.ok { background: linear-gradient(135deg, rgba(16, 185, 129, 0.16), rgba(18, 25, 39, 0.94)); border-color: rgba(16, 185, 129, 0.6); }
    .hero-card.info { background: linear-gradient(135deg, rgba(59, 130, 246, 0.16), rgba(18, 25, 39, 0.94)); border-color: rgba(59, 130, 246, 0.55); }
    .hero-card.warn { background: linear-gradient(135deg, rgba(245, 158, 11, 0.16), rgba(18, 25, 39, 0.94)); border-color: rgba(245, 158, 11, 0.6); }
    .hero-card.err { background: linear-gradient(135deg, rgba(239, 68, 68, 0.16), rgba(18, 25, 39, 0.94)); border-color: rgba(239, 68, 68, 0.6); }

    .hero-top {
      display: flex;
      justify-content: space-between;
      align-items: flex-start;
      gap: 12px;
      flex-wrap: wrap;
    }
    .hero-host {
      font-size: 0.82rem;
      font-weight: 700;
      color: var(--muted);
      margin-bottom: 3px;
    }
    .hero-title {
      font-size: 1.32rem;
      font-weight: 800;
      margin: 0;
      letter-spacing: -0.015em;
    }
    .hero-summary {
      font-size: 0.96rem;
      color: #d6e0ee;
      margin: 8px 0 0;
      max-width: 820px;
    }
    .meta-pills {
      display: flex;
      align-items: center;
      gap: 7px;
      flex-wrap: wrap;
    }

    /* Badges */
    .badge {
      display: inline-flex;
      align-items: center;
      gap: 5px;
      padding: 3px 10px;
      border-radius: 999px;
      font-size: 0.76rem;
      font-weight: 700;
      letter-spacing: 0.015em;
      border: 1px solid transparent;
      white-space: nowrap;
    }
    .badge.ok { background: var(--emerald-soft); border-color: rgba(16, 185, 129, 0.55); color: var(--emerald-text); }
    .badge.warn { background: var(--amber-soft); border-color: rgba(245, 158, 11, 0.55); color: var(--amber-text); }
    .badge.err { background: var(--coral-soft); border-color: rgba(239, 68, 68, 0.55); color: var(--coral-text); }
    .badge.info { background: var(--blue-soft); border-color: rgba(59, 130, 246, 0.55); color: var(--blue-text); }
    .badge.violet { background: var(--violet-soft); border-color: rgba(139, 92, 246, 0.55); color: var(--violet-text); }
    .badge.neutral { background: var(--panel-alt); border-color: var(--border); color: var(--muted); }

    /* Navigation Tabs */
    .tab-nav {
      display: flex;
      gap: 5px;
      padding: 5px;
      background: var(--panel-solid);
      border: 1px solid var(--border);
      border-radius: 13px;
      margin-bottom: 18px;
      overflow-x: auto;
    }
    .tab-btn {
      flex: 1 1 auto;
      display: inline-flex;
      align-items: center;
      justify-content: center;
      gap: 7px;
      padding: 10px 14px;
      border-radius: 9px;
      border: 1px solid transparent;
      background: transparent;
      color: var(--muted);
      font-size: 0.88rem;
      font-weight: 600;
      cursor: pointer;
      white-space: nowrap;
      transition: background 0.15s, color 0.15s, border-color 0.15s;
    }
    .tab-btn:hover {
      color: var(--text);
      background: rgba(255, 255, 255, 0.04);
    }
    .tab-btn[aria-selected="true"] {
      background: var(--panel-alt);
      color: #fff;
      border-color: rgba(59, 130, 246, 0.5);
      box-shadow: 0 2px 10px rgba(0, 0, 0, 0.25);
    }
    .tab-pill {
      padding: 1px 7px;
      border-radius: 999px;
      font-size: 0.72rem;
      background: rgba(59, 130, 246, 0.2);
      color: var(--blue-text);
    }
    .tab-panel {
      animation: fadeSlideIn 0.2s ease-out;
    }

    /* Visual Charts Grid (Simple Donut + Pie on Summary Tab) */
    .charts-grid {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(420px, 1fr));
      gap: 16px;
      margin-bottom: 16px;
    }
    @media (max-width: 560px) {
      .charts-grid { grid-template-columns: 1fr; }
    }
    .chart-card {
      background: var(--panel);
      border: 1px solid var(--border);
      border-radius: 16px;
      padding: 18px 20px;
    }
    .chart-title {
      font-size: 0.98rem;
      font-weight: 700;
      margin: 0 0 14px;
    }
    .chart-body {
      display: flex;
      align-items: center;
      gap: 18px;
      flex-wrap: wrap;
    }
    .svg-wrap {
      width: 156px;
      height: 156px;
      flex: 0 0 156px;
      margin: 0 auto;
    }
    .svg-wrap svg {
      width: 100%;
      height: 100%;
      overflow: visible;
    }
    .donut-seg, .pie-wedge {
      transition: opacity 0.2s, transform 0.2s;
      cursor: pointer;
    }
    .pie-wedge { transform-origin: 110px 110px; }
    .pie-wedge.is-hovered, .pie-wedge:hover {
      transform: scale(1.05);
      filter: brightness(1.12);
    }
    .donut-seg.is-hovered, .donut-seg:hover {
      filter: brightness(1.18);
    }
    .donut-score-num {
      font-size: 36px;
      font-weight: 800;
      fill: var(--text);
    }
    .donut-score-sub {
      font-size: 12px;
      font-weight: 700;
      fill: var(--muted);
      letter-spacing: 0.04em;
      text-transform: uppercase;
    }

    .chart-legend {
      flex: 1 1 200px;
      display: flex;
      flex-direction: column;
      gap: 7px;
    }
    .legend-row {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 10px;
      padding: 7px 10px;
      border-radius: 9px;
      background: rgba(15, 22, 36, 0.65);
      border: 1px solid var(--border-subtle);
      font-size: 0.84rem;
      transition: border-color 0.15s, background 0.15s;
    }
    .legend-row.is-hovered, .legend-row:hover {
      border-color: var(--accent);
      background: rgba(59, 130, 246, 0.09);
    }
    .legend-left {
      display: flex;
      align-items: center;
      gap: 8px;
    }
    .swatch {
      width: 10px;
      height: 10px;
      border-radius: 50%;
      flex: 0 0 10px;
    }
    .swatch.emerald { background: #10b981; }
    .swatch.blue { background: #3b82f6; }
    .swatch.violet { background: #8b5cf6; }
    .swatch.amber { background: #f59e0b; }
    .swatch.coral { background: #ef4444; }
    .swatch.slate { background: #475569; }

    .legend-name { font-weight: 600; color: var(--text); }
    .legend-val {
      font-weight: 700;
      font-size: 0.8rem;
      color: var(--muted);
      white-space: nowrap;
    }

    /* Beginner 4-Question Scannable Checklist (Tab 1) */
    .simple-checks {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(420px, 1fr));
      gap: 12px;
      margin-bottom: 16px;
    }
    @media (max-width: 560px) {
      .simple-checks { grid-template-columns: 1fr; }
    }
    .simple-row {
      background: var(--panel);
      border: 1px solid var(--border);
      border-radius: 13px;
      padding: 14px 16px;
      display: flex;
      align-items: flex-start;
      gap: 13px;
    }
    .simple-icon {
      width: 30px;
      height: 30px;
      border-radius: 50%;
      flex: 0 0 30px;
      display: flex;
      align-items: center;
      justify-content: center;
      font-weight: 800;
      font-size: 0.92rem;
    }
    .simple-icon.ok { background: var(--emerald-soft); color: var(--emerald-text); border: 1px solid rgba(16, 185, 129, 0.45); }
    .simple-icon.warn { background: var(--amber-soft); color: var(--amber-text); border: 1px solid rgba(245, 158, 11, 0.45); }
    .simple-icon.err { background: var(--coral-soft); color: var(--coral-text); border: 1px solid rgba(239, 68, 68, 0.45); }
    .simple-icon.wait { background: var(--violet-soft); color: var(--violet-text); border: 1px solid rgba(139, 92, 246, 0.45); }

    .simple-title {
      font-size: 0.94rem;
      font-weight: 700;
      margin: 0 0 2px;
    }
    .simple-text {
      font-size: 0.86rem;
      color: var(--muted);
      margin: 0;
    }

    /* Simple Bottom-Line Box */
    .takeaway-box {
      background: rgba(18, 25, 39, 0.72);
      border: 1px solid var(--border);
      border-radius: 14px;
      padding: 16px 20px;
      display: flex;
      justify-content: space-between;
      align-items: center;
      gap: 16px;
      flex-wrap: wrap;
    }
    .takeaway-label {
      font-size: 0.76rem;
      font-weight: 700;
      text-transform: uppercase;
      letter-spacing: 0.05em;
      color: var(--blue-text);
      margin-bottom: 3px;
    }
    .takeaway-text {
      font-size: 0.92rem;
      color: var(--text);
      margin: 0;
      max-width: 680px;
    }

    /* Visual Connection & Timeline Panels (Tab 2) */
    .visual-panel {
      background: var(--panel);
      border: 1px solid var(--border);
      border-radius: 16px;
      padding: 20px;
      margin-bottom: 18px;
    }
    .panel-head {
      display: flex;
      justify-content: space-between;
      align-items: center;
      gap: 8px;
      margin-bottom: 4px;
    }
    .panel-sub {
      font-size: 0.84rem;
      color: var(--muted);
      margin: 0 0 14px;
    }
    .flow-track {
      display: flex;
      align-items: stretch;
      gap: 10px;
      overflow-x: auto;
      padding: 6px 2px 4px;
    }
    .flow-node {
      flex: 1 1 175px;
      min-width: 165px;
      background: var(--bg-elev);
      border: 1px solid var(--border);
      border-radius: 12px;
      padding: 13px 14px;
      display: flex;
      flex-direction: column;
      gap: 5px;
      transition: transform 0.15s, border-color 0.15s;
    }
    .flow-node.clickable { cursor: pointer; }
    .flow-node.clickable:hover {
      transform: translateY(-2px);
      border-color: var(--accent);
    }
    .flow-node.ok { border-color: rgba(16, 185, 129, 0.5); }
    .flow-node.warn { border-color: rgba(245, 158, 11, 0.65); }
    .flow-role {
      font-size: 0.72rem;
      text-transform: uppercase;
      letter-spacing: 0.05em;
      color: var(--muted);
      font-weight: 700;
    }
    .flow-name {
      font-size: 0.9rem;
      font-weight: 700;
      word-break: break-word;
    }
    .flow-meta {
      font-size: 0.78rem;
      color: var(--muted);
    }
    .flow-connector {
      display: flex;
      flex-direction: column;
      align-items: center;
      justify-content: center;
      min-width: 128px;
      padding: 0 4px;
      text-align: center;
      gap: 5px;
    }
    .flow-arrow-mini {
      display: flex;
      align-items: center;
      justify-content: center;
      color: var(--muted);
      font-size: 1.05rem;
      padding: 0 2px;
    }
    .tunnel-pill {
      padding: 5px 10px;
      border-radius: 999px;
      font-size: 0.74rem;
      font-weight: 700;
      border: 1px solid var(--border);
    }
    .tunnel-pill.pqc {
      background: var(--emerald-soft);
      border-color: var(--emerald);
      color: var(--emerald-text);
      box-shadow: 0 0 14px rgba(16, 185, 129, 0.22);
    }
    .tunnel-pill.classical {
      background: var(--amber-soft);
      border-color: var(--amber);
      color: var(--amber-text);
    }

    .timeline-svg-box {
      width: 100%;
      overflow-x: auto;
    }
    .timeline-svg-box svg {
      width: 100%;
      min-width: 640px;
      height: auto;
      display: block;
    }

    /* Technical Grids (Tab 3 & Tab 4) */
    .grid-2 {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(440px, 1fr));
      gap: 16px;
      margin-bottom: 20px;
    }
    @media (max-width: 560px) {
      .grid-2 { grid-template-columns: 1fr; }
    }
    .card {
      background: var(--panel);
      border: 1px solid var(--border);
      border-radius: 14px;
      padding: 18px 20px;
      display: flex;
      flex-direction: column;
      gap: 10px;
    }
    .card-header {
      display: flex;
      justify-content: space-between;
      align-items: flex-start;
      gap: 10px;
    }
    .card-title {
      font-size: 1rem;
      font-weight: 700;
      margin: 0;
    }

    .matrix-grid {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(290px, 1fr));
      gap: 12px;
      margin-bottom: 20px;
    }
    .matrix-tile {
      background: var(--panel);
      border: 1px solid var(--border);
      border-radius: 12px;
      padding: 14px 16px;
      display: flex;
      flex-direction: column;
      gap: 6px;
    }
    .matrix-top {
      display: flex;
      justify-content: space-between;
      align-items: center;
      gap: 8px;
    }
    .matrix-name { font-weight: 700; font-size: 0.9rem; }
    .matrix-detail { font-size: 0.82rem; color: var(--muted); margin: 0; }

    .kv-list {
      display: grid;
      grid-template-columns: 165px 1fr;
      gap: 7px 12px;
      font-size: 0.85rem;
      margin-top: 4px;
    }
    @media (max-width: 480px) {
      .kv-list { grid-template-columns: 1fr; gap: 2px; }
      .kv-key { margin-top: 6px; }
    }
    .kv-key { color: var(--muted); font-weight: 500; }
    .kv-val {
      color: var(--text);
      font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
      font-size: 0.82rem;
      word-break: break-word;
    }

    .section-title {
      font-size: 1.05rem;
      font-weight: 700;
      margin: 18px 0 12px;
    }
    .chain-list, .rec-list {
      display: flex;
      flex-direction: column;
      gap: 12px;
    }
    .cert-card {
      background: var(--panel);
      border: 1px solid var(--border);
      border-radius: 13px;
      padding: 16px 20px;
      transition: box-shadow 0.3s, border-color 0.3s;
    }
    .cert-card.p256-ca { border-color: rgba(245, 158, 11, 0.7); }
    .cert-card.flash-highlight {
      border-color: var(--accent);
      box-shadow: 0 0 0 3px rgba(59, 130, 246, 0.35);
    }
    .cert-top {
      display: flex;
      justify-content: space-between;
      align-items: center;
      flex-wrap: wrap;
      gap: 8px;
      margin-bottom: 10px;
    }
    .cert-heading { font-weight: 700; font-size: 0.97rem; }

    .rec-item {
      background: var(--panel);
      border: 1px solid var(--border);
      border-left: 4px solid var(--border);
      border-radius: 10px;
      padding: 13px 16px;
    }
    .rec-item.critical { border-left-color: var(--coral); }
    .rec-item.high { border-left-color: var(--amber); }
    .rec-item.medium { border-left-color: #eab308; }
    .rec-item.info { border-left-color: var(--blue); }
    .rec-title { font-weight: 700; font-size: 0.92rem; margin: 0 0 4px; }
    .rec-detail { font-size: 0.87rem; color: var(--muted); margin: 0; }

    .raw-block {
      background: var(--panel);
      border: 1px solid var(--border);
      border-radius: 13px;
      padding: 16px 18px;
      margin-bottom: 16px;
    }
    .raw-head {
      display: flex;
      justify-content: space-between;
      align-items: center;
      gap: 10px;
      margin-bottom: 10px;
    }
    .raw-title { font-weight: 700; font-size: 0.94rem; margin: 0; }
    pre {
      background: #080c14;
      border: 1px solid var(--border);
      border-radius: 9px;
      padding: 14px;
      overflow-x: auto;
      font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
      font-size: 0.81rem;
      line-height: 1.5;
      margin: 0;
      white-space: pre;
      max-height: 460px;
    }

    @keyframes spin {
      to { transform: rotate(360deg); }
    }
    @keyframes slideBar {
      0% { transform: translateX(-100%); }
      100% { transform: translateX(240%); }
    }
    @keyframes fadeSlideIn {
      from { opacity: 0; transform: translateY(4px); }
      to { opacity: 1; transform: translateY(0); }
    }

    @media (prefers-reduced-motion: reduce) {
      *, *::before, *::after {
        animation-duration: 0.01ms !important;
        animation-iteration-count: 1 !important;
        transition-duration: 0.01ms !important;
      }
    }
`;
}
