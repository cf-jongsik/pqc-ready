export function renderClientScript(): string {
	return `
    const SVG_NS = 'http://www.w3.org/2000/svg';
    const form = document.getElementById('checkForm');
    const input = document.getElementById('hostInput');
    const submitBtn = document.getElementById('submitBtn');
    const rescanBtn = document.getElementById('rescanBtn');
    const loadingPanel = document.getElementById('loadingPanel');
    const errorBox = document.getElementById('errorBox');
    const modeNoteBox = document.getElementById('modeNoteBox');
    const reportRoot = document.getElementById('reportRoot');
    const copyLinkBtn = document.getElementById('copyLinkBtn');

    let lastInspectedHost = '';

    function el(tag, className, text) {
      const node = document.createElement(tag);
      if (className) node.className = className;
      if (text !== undefined && text !== null) node.textContent = String(text);
      return node;
    }

    function svgEl(tag, attrs) {
      const node = document.createElementNS(SVG_NS, tag);
      if (attrs) {
        for (const [k, v] of Object.entries(attrs)) {
          if (v !== undefined && v !== null) node.setAttribute(k, String(v));
        }
      }
      return node;
    }

    function setBadge(node, label, variant) {
      node.textContent = label;
      node.className = 'badge ' + variant;
    }

    function renderKv(container, pairs) {
      container.replaceChildren();
      for (const [k, v] of pairs) {
        if (v === undefined || v === null || v === '') continue;
        container.appendChild(el('div', 'kv-key', k));
        container.appendChild(el('div', 'kv-val', v));
      }
    }

    async function copyToClipboard(text, btnNode, defaultLabel) {
      try {
        await navigator.clipboard.writeText(text);
        btnNode.textContent = 'Copied!';
        setTimeout(() => { btnNode.textContent = defaultLabel; }, 1600);
      } catch {
        btnNode.textContent = 'Copy failed';
        setTimeout(() => { btnNode.textContent = defaultLabel; }, 1600);
      }
    }

    // --- Accessible Tab Controller ---
    const tabButtons = Array.from(document.querySelectorAll('[role="tab"]'));
    const tabPanels = Array.from(document.querySelectorAll('[role="tabpanel"]'));

    function activateTab(tabId, updateHash) {
      for (const btn of tabButtons) {
        const selected = btn.getAttribute('data-tab') === tabId;
        btn.setAttribute('aria-selected', selected ? 'true' : 'false');
        btn.tabIndex = selected ? 0 : -1;
      }
      for (const panel of tabPanels) {
        panel.hidden = panel.getAttribute('data-panel') !== tabId;
      }
      if (updateHash) {
        const u = new URL(window.location.href);
        u.hash = 'tab=' + tabId;
        window.history.replaceState(null, '', u.toString());
      }
    }

    for (let i = 0; i < tabButtons.length; i++) {
      const btn = tabButtons[i];
      btn.addEventListener('click', () => {
        activateTab(btn.getAttribute('data-tab'), true);
      });
      btn.addEventListener('keydown', (e) => {
        if (e.key !== 'ArrowRight' && e.key !== 'ArrowLeft') return;
        e.preventDefault();
        const nextIdx = e.key === 'ArrowRight'
          ? (i + 1) % tabButtons.length
          : (i - 1 + tabButtons.length) % tabButtons.length;
        tabButtons[nextIdx].focus();
        activateTab(tabButtons[nextIdx].getAttribute('data-tab'), true);
      });
    }

    function jumpToCertCard(certIndex) {
      activateTab('chain', true);
      const card = document.getElementById('cert-card-' + certIndex);
      if (card) {
        card.scrollIntoView({ behavior: 'smooth', block: 'center' });
        card.classList.add('flash-highlight');
        setTimeout(() => card.classList.remove('flash-highlight'), 1800);
      }
    }

    // --- Chart 1: Beginner-Friendly 3-Pillar Safety Donut (Zero Jargon!) ---
    function computeSimpleScore(d) {
      const isPqKex = d.tls.protocolVersion === 'TLS 1.3' && d.tls.isKeyExchangePqcReady && !d.tls.usesObsoleteDraftKyber;
      const kexPts = isPqKex ? 45 : (d.tls.protocolVersion === 'TLS 1.3' ? 18 : 0);

      let chromePts = 0;
      if (d.chromeP256Policy.verdict === 'not-affected') {
        chromePts = 35;
      } else if (d.chromeP256Policy.verdict === 'affected' && !d.chromeP256Policy.currentCertLivesPastDeadline) {
        chromePts = 15;
      }

      const certPts = (d.leafPqc.isPqcReady && d.chainPqc.isAllPqcReady)
        ? 20
        : (d.leafPqc.status === 'partial' || d.chainPqc.status === 'partial' ? 10 : 0);

      return {
        totalScore: kexPts + chromePts + certPts,
        items: [
          {
            label: 'Traffic Privacy Today',
            status: isPqKex ? 'Protected' : 'Needs Upgrade',
            earned: kexPts,
            max: 45,
            color: isPqKex ? '#10b981' : '#f59e0b',
            swatch: isPqKex ? 'emerald' : 'amber'
          },
          {
            label: 'Chrome Mar 2027 Ready',
            status: d.chromeP256Policy.verdict === 'not-affected'
              ? 'Safe'
              : (d.chromeP256Policy.currentCertLivesPastDeadline ? 'Urgent Fix' : 'Update Needed'),
            earned: chromePts,
            max: 35,
            color: d.chromeP256Policy.verdict === 'not-affected'
              ? '#3b82f6'
              : (d.chromeP256Policy.currentCertLivesPastDeadline ? '#ef4444' : '#f59e0b'),
            swatch: d.chromeP256Policy.verdict === 'not-affected'
              ? 'blue'
              : (d.chromeP256Policy.currentCertLivesPastDeadline ? 'coral' : 'amber')
          },
          {
            label: 'Quantum Certificates',
            status: certPts === 20 ? 'Active' : (certPts === 10 ? 'Trial' : '2027 Rollout'),
            earned: certPts,
            max: 20,
            color: certPts === 20 ? '#10b981' : '#8b5cf6',
            swatch: certPts === 20 ? 'emerald' : 'violet'
          }
        ]
      };
    }

    function renderReadinessDonut(d) {
      const svgBox = document.getElementById('donutSvgBox');
      const legendBox = document.getElementById('donutLegend');
      svgBox.replaceChildren();
      legendBox.replaceChildren();

      const { totalScore, items } = computeSimpleScore(d);
      const r = 82;
      const cx = 110;
      const cy = 110;
      const circumference = 2 * Math.PI * r;

      const svg = svgEl('svg', { viewBox: '0 0 220 220', role: 'img', 'aria-label': 'Readiness score ' + totalScore + ' percent' });
      svg.appendChild(svgEl('circle', {
        cx, cy, r,
        fill: 'none',
        stroke: '#1e293b',
        'stroke-width': '22'
      }));

      let cursorPts = 0;
      const segElements = [];

      items.forEach((item, idx) => {
        if (item.earned > 0) {
          const segLen = (item.earned / 100) * circumference;
          const gap = item.earned >= 99 ? 0 : 3;
          const visibleLen = Math.max(2, segLen - gap);
          const offset = circumference * 0.25 - (cursorPts / 100) * circumference;

          const circle = svgEl('circle', {
            cx, cy, r,
            fill: 'none',
            stroke: item.color,
            'stroke-width': '22',
            'stroke-dasharray': visibleLen.toFixed(2) + ' ' + (circumference - visibleLen).toFixed(2),
            'stroke-dashoffset': offset.toFixed(2),
            class: 'donut-seg'
          });
          circle.appendChild(svgEl('title', null)).textContent = item.label + ': ' + item.status;
          svg.appendChild(circle);
          segElements[idx] = circle;
        }
        cursorPts += item.max;
      });

      const scoreTxt = svgEl('text', { x: cx, y: cy - 2, 'text-anchor': 'middle', 'dominant-baseline': 'central', class: 'donut-score-num' });
      scoreTxt.textContent = totalScore + '%';
      svg.appendChild(scoreTxt);

      const word =
        totalScore >= 90 ? 'Full PQC' :
        totalScore >= 75 ? 'Good Today' :
        totalScore >= 45 ? 'Fair' : 'Needs Work';
      const subTxt = svgEl('text', { x: cx, y: cy + 27, 'text-anchor': 'middle', class: 'donut-score-sub' });
      subTxt.textContent = word;
      svg.appendChild(subTxt);

      svgBox.appendChild(svg);

      items.forEach((item, idx) => {
        const row = el('div', 'legend-row');
        const left = el('div', 'legend-left');
        left.appendChild(el('span', 'swatch ' + item.swatch));
        left.appendChild(el('span', 'legend-name', item.label));
        row.appendChild(left);
        row.appendChild(el('span', 'legend-val', item.status));

        const seg = segElements[idx];
        if (seg) {
          row.addEventListener('mouseenter', () => { row.classList.add('is-hovered'); seg.classList.add('is-hovered'); });
          row.addEventListener('mouseleave', () => { row.classList.remove('is-hovered'); seg.classList.remove('is-hovered'); });
          seg.addEventListener('mouseenter', () => { row.classList.add('is-hovered'); seg.classList.add('is-hovered'); });
          seg.addEventListener('mouseleave', () => { row.classList.remove('is-hovered'); seg.classList.remove('is-hovered'); });
        }
        legendBox.appendChild(row);
      });
    }

    // --- Chart 2: Simple 3-Slice Certificate Health Pie Chart ---
    function polarToCartesian(cx, cy, r, angleRad) {
      return { x: cx + r * Math.cos(angleRad), y: cy + r * Math.sin(angleRad) };
    }

    function buildPieWedgePath(cx, cy, r, startAngle, endAngle) {
      const start = polarToCartesian(cx, cy, r, startAngle);
      const end = polarToCartesian(cx, cy, r, endAngle);
      const largeArc = endAngle - startAngle > Math.PI ? 1 : 0;
      return [
        'M', cx.toFixed(2), cy.toFixed(2),
        'L', start.x.toFixed(2), start.y.toFixed(2),
        'A', r, r, 0, largeArc, 1, end.x.toFixed(2), end.y.toFixed(2),
        'Z'
      ].join(' ');
    }

    function renderChainPieChart(d) {
      const svgBox = document.getElementById('pieSvgBox');
      const legendBox = document.getElementById('pieLegend');
      svgBox.replaceChildren();
      legendBox.replaceChildren();

      const buckets = [
        { key: 'pqc', label: 'Quantum-Proof', color: '#10b981', swatch: 'emerald', count: 0 },
        { key: 'safe', label: 'Safe in Chrome 2027', color: '#3b82f6', swatch: 'blue', count: 0 },
        { key: 'retiring', label: 'Retiring in Chrome 2027', color: '#f59e0b', swatch: 'amber', count: 0 }
      ];

      for (const cert of d.certificates) {
        if (cert.certPqcStatus === 'ready' || cert.certPqcStatus === 'partial') {
          buckets[0].count++;
        } else if (cert.role !== 'leaf' && cert.publicKey.isP256) {
          buckets[2].count++;
        } else {
          buckets[1].count++;
        }
      }

      const total = d.certificates.length || 1;
      const nonEmpty = buckets.filter((b) => b.count > 0);
      const cx = 110;
      const cy = 110;
      const r = 88;

      const svg = svgEl('svg', { viewBox: '0 0 220 220', role: 'img', 'aria-label': 'Certificate chain health pie chart' });
      const wedgeMap = new Map();

      if (nonEmpty.length === 1) {
        const only = nonEmpty[0];
        const fullCircle = svgEl('circle', {
          cx, cy, r,
          fill: only.color,
          stroke: '#0b0f17',
          'stroke-width': '2',
          class: 'pie-wedge'
        });
        fullCircle.appendChild(svgEl('title', null)).textContent = only.label + ': ' + only.count + ' of ' + total;
        svg.appendChild(fullCircle);
        wedgeMap.set(only.key, fullCircle);
      } else {
        let angle = -Math.PI / 2;
        for (const b of nonEmpty) {
          const sliceAngle = (b.count / total) * Math.PI * 2;
          const path = svgEl('path', {
            d: buildPieWedgePath(cx, cy, r, angle, angle + sliceAngle),
            fill: b.color,
            stroke: '#0b0f17',
            'stroke-width': '2.5',
            class: 'pie-wedge'
          });
          path.appendChild(svgEl('title', null)).textContent = b.label + ': ' + b.count + ' of ' + total;
          svg.appendChild(path);
          wedgeMap.set(b.key, path);
          angle += sliceAngle;
        }
      }

      svgBox.appendChild(svg);

      for (const b of buckets) {
        const row = el('div', 'legend-row');
        const left = el('div', 'legend-left');
        left.appendChild(el('span', 'swatch ' + (b.count > 0 ? b.swatch : 'slate')));
        left.appendChild(el('span', 'legend-name', b.label));
        row.appendChild(left);
        row.appendChild(el('span', 'legend-val', b.count + ' of ' + total));

        const wedge = wedgeMap.get(b.key);
        if (wedge) {
          row.addEventListener('mouseenter', () => { row.classList.add('is-hovered'); wedge.classList.add('is-hovered'); });
          row.addEventListener('mouseleave', () => { row.classList.remove('is-hovered'); wedge.classList.remove('is-hovered'); });
          wedge.addEventListener('mouseenter', () => { row.classList.add('is-hovered'); wedge.classList.add('is-hovered'); });
          wedge.addEventListener('mouseleave', () => { row.classList.remove('is-hovered'); wedge.classList.remove('is-hovered'); });
        }
        legendBox.appendChild(row);
      }
    }

    // --- Render Clean 4-Question Checklist & Plain-English Takeaway (Tab 1) ---
    function renderSimpleSummaryTab(d) {
      const isPqKex = d.tls.protocolVersion === 'TLS 1.3' && d.tls.isKeyExchangePqcReady && !d.tls.usesObsoleteDraftKyber;
      const checksBox = document.getElementById('simpleChecks');
      checksBox.replaceChildren();

      const rows = [
        {
          icon: isPqKex ? ['✓', 'ok'] : ['!', 'warn'],
          title: 'Visitor Traffic Privacy Today',
          text: isPqKex
            ? 'Protected! Connections use quantum-safe encryption so recorded traffic cannot be unlocked later.'
            : 'Uses older pre-quantum encryption. Upgrading the server or CDN will protect visitor traffic today.'
        },
        {
          icon: d.chromeP256Policy.verdict === 'not-affected'
            ? ['✓', 'ok']
            : (d.chromeP256Policy.currentCertLivesPastDeadline ? ['!', 'err'] : ['!', 'warn']),
          title: 'Google Chrome (March 15, 2027 Update)',
          text: d.chromeP256Policy.verdict === 'not-affected'
            ? 'Safe! Visitors using Chrome will not see any security warning when Chrome updates on March 15, 2027.'
            : (d.chromeP256Policy.currentCertLivesPastDeadline
                ? 'Needs replacement before March 15, 2027 — otherwise Chrome will show visitors a full-page warning.'
                : 'Uses an authority Chrome retires on March 15, 2027. Make sure the next certificate renewal switches providers.')
        },
        {
          icon: d.leafPqc.isPqcReady ? ['✓', 'ok'] : ['⏳', 'wait'],
          title: 'Website Certificate (Leaf)',
          text: d.leafPqc.isPqcReady
            ? 'Already uses a next-generation quantum-proof certificate.'
            : 'Uses a standard certificate today — this is normal while browsers roll out quantum certificates in 2027.'
        },
        {
          icon: d.chainPqc.isAllPqcReady ? ['✓', 'ok'] : ['⏳', 'wait'],
          title: 'Full Certificate Chain',
          text: d.chainPqc.isAllPqcReady
            ? 'Every certificate in the trust chain is quantum-proof.'
            : d.chainPqc.pqcReadyCertificates + ' of ' + d.chainPqc.totalCertificates + ' certificates in the chain are quantum-proof today.'
        }
      ];

      for (const r of rows) {
        const card = el('div', 'simple-row');
        card.appendChild(el('div', 'simple-icon ' + r.icon[1], r.icon[0]));
        const body = el('div');
        body.appendChild(el('h3', 'simple-title', r.title));
        body.appendChild(el('p', 'simple-text', r.text));
        card.appendChild(body);
        checksBox.appendChild(card);
      }

      // Simple 1-sentence Bottom Line
      const takeaway = document.getElementById('takeawayText');
      if (isPqKex && d.chromeP256Policy.verdict === 'not-affected') {
        takeaway.textContent = 'No urgent action needed. Visitor data is already quantum-protected today, and this site will keep working smoothly in Chrome past March 15, 2027.';
      } else if (isPqKex && d.chromeP256Policy.affected) {
        takeaway.textContent = d.chromeP256Policy.currentCertLivesPastDeadline
          ? 'Visitor encryption is great today, but you must replace your SSL certificate with a non-P-256 provider before March 15, 2027 so Chrome does not block visitors.'
          : 'Visitor encryption is great today. Just confirm your hosting provider or certificate renewal switches off the retiring P-256 authority before March 15, 2027.';
      } else if (!isPqKex && d.chromeP256Policy.verdict === 'not-affected') {
        takeaway.textContent = 'Your certificate is safe for Chrome 2027, but enabling modern post-quantum TLS key exchange on your web server or CDN is recommended to protect visitor privacy.';
      } else {
        takeaway.textContent = 'Enable modern post-quantum TLS encryption on your server/CDN, and switch to an updated certificate authority before March 15, 2027.';
      }
    }

    // --- Tab 2: Visual Connection Map & Timeline ---
    function renderTrustJourneyFlow(d) {
      const track = document.getElementById('flowTrack');
      track.replaceChildren();

      const browserNode = el('div', 'flow-node');
      browserNode.appendChild(el('div', 'flow-role', 'Visitor Browser'));
      browserNode.appendChild(el('div', 'flow-name', 'Chrome / Modern Client'));
      browserNode.appendChild(el('div', 'flow-meta', 'Connects on port ' + d.port));
      track.appendChild(browserNode);

      const tunnelConn = el('div', 'flow-connector');
      const isPqKex = d.tls.isKeyExchangePqcReady && !d.tls.usesObsoleteDraftKyber;
      tunnelConn.appendChild(
        el('span', 'tunnel-pill ' + (isPqKex ? 'pqc' : 'classical'), isPqKex ? 'Quantum-Safe Tunnel' : 'Classical Tunnel')
      );
      tunnelConn.appendChild(el('div', 'flow-meta', d.tls.protocolVersion + ' · ' + (d.tls.keyExchangeGroupName || 'Classical')));
      track.appendChild(tunnelConn);

      d.certificates.forEach((cert, idx) => {
        if (idx > 0) track.appendChild(el('div', 'flow-arrow-mini', '→'));
        const isImpactedCa = cert.role !== 'leaf' && cert.publicKey.isP256;
        const tone = isImpactedCa ? 'warn' : (cert.certPqcStatus === 'ready' || cert.publicKey.isCnsa10Compliant ? 'ok' : '');
        const node = el('div', 'flow-node clickable ' + tone);
        node.setAttribute('role', 'button');
        node.tabIndex = 0;
        const friendlyRole =
          cert.role === 'leaf' ? '1. Website Cert' :
          cert.role === 'intermediate' ? (idx + 1) + '. Issuing Authority' :
          (idx + 1) + '. Root Trust Vault';
        node.appendChild(el('div', 'flow-role', friendlyRole));
        node.appendChild(el('div', 'flow-name', cert.commonName || cert.subject));
        node.appendChild(
          el('div', 'flow-meta', isImpactedCa ? 'Retiring in Chrome Mar 2027' : cert.publicKey.algorithmName)
        );
        node.addEventListener('click', () => jumpToCertCard(cert.index));
        node.addEventListener('keydown', (e) => {
          if (e.key === 'Enter' || e.key === ' ') {
            e.preventDefault();
            jumpToCertCard(cert.index);
          }
        });
        track.appendChild(node);
      });
    }

    function renderRoadmapTimeline(d) {
      const box = document.getElementById('timelineSvgBox');
      box.replaceChildren();

      const svg = svgEl('svg', { viewBox: '0 0 860 128', role: 'img', 'aria-label': 'Chrome March 15, 2027 and Post-Quantum Cryptography timeline' });
      const nowMs = Date.parse(d.inspectedAt) || Date.parse('2026-12-08T00:00:00Z');
      const mar2027Ms = Date.parse('2027-03-15T00:00:00Z');
      const q32027Ms = Date.parse('2027-09-01T00:00:00Z');
      const y2029Ms = Date.parse('2029-01-01T00:00:00Z');

      function dateToX(ms) {
        if (ms <= nowMs) return 60;
        if (ms <= mar2027Ms) return 60 + ((ms - nowMs) / Math.max(1, mar2027Ms - nowMs)) * (360 - 60);
        if (ms <= q32027Ms) return 360 + ((ms - mar2027Ms) / (q32027Ms - mar2027Ms)) * (580 - 360);
        if (ms <= y2029Ms) return 580 + ((ms - q32027Ms) / (y2029Ms - q32027Ms)) * (800 - 580);
        return 815;
      }

      svg.appendChild(svgEl('line', { x1: 50, y1: 64, x2: 815, y2: 64, stroke: '#25334d', 'stroke-width': '4', 'stroke-linecap': 'round' }));
      svg.appendChild(svgEl('line', {
        x1: 360, y1: 20, x2: 360, y2: 108,
        stroke: d.chromeP256Policy.affected ? '#f59e0b' : '#475569',
        'stroke-width': '1.5',
        'stroke-dasharray': '4 3'
      }));

      const milestones = [
        { x: 60, top: 'Today', bottom: (d.inspectedAt || '').slice(0, 10), color: '#3b82f6' },
        { x: 360, top: 'Mar 15, 2027', bottom: 'Chrome P-256 CA Cutoff', color: d.chromeP256Policy.affected ? '#f59e0b' : '#64748b' },
        { x: 580, top: 'Q3 2027', bottom: 'Chrome Quantum Certs', color: '#8b5cf6' },
        { x: 800, top: '2029', bottom: 'Full Quantum Target', color: '#10b981' }
      ];

      for (const m of milestones) {
        svg.appendChild(svgEl('circle', { cx: m.x, cy: 64, r: 7, fill: m.color, stroke: '#0b0f17', 'stroke-width': '2' }));
        const t1 = svgEl('text', { x: m.x, y: 42, 'text-anchor': 'middle', fill: '#e2e8f0', 'font-size': '12', 'font-weight': '700' });
        t1.textContent = m.top;
        svg.appendChild(t1);
        const t2 = svgEl('text', { x: m.x, y: 92, 'text-anchor': 'middle', fill: '#94a3b8', 'font-size': '11' });
        t2.textContent = m.bottom;
        svg.appendChild(t2);
      }

      const leaf = d.certificates[0];
      if (leaf && leaf.notAfter) {
        const expMs = Date.parse(leaf.notAfter);
        if (!Number.isNaN(expMs)) {
          const expX = Math.max(88, Math.min(815, dateToX(expMs)));
          const breaksInChrome = d.chromeP256Policy.affected && expMs >= mar2027Ms;
          const pinColor = breaksInChrome ? '#ef4444' : '#06b6d4';

          svg.appendChild(svgEl('line', {
            x1: 60, y1: 64, x2: expX.toFixed(1), y2: 64,
            stroke: pinColor,
            'stroke-width': '5',
            'stroke-linecap': 'round'
          }));
          svg.appendChild(svgEl('circle', {
            cx: expX.toFixed(1), cy: 64, r: 8.5,
            fill: pinColor,
            stroke: '#ffffff',
            'stroke-width': '2'
          }));
          const expLabel = svgEl('text', {
            x: expX.toFixed(1),
            y: 114,
            'text-anchor': 'middle',
            fill: breaksInChrome ? '#fca5a5' : '#67e8f9',
            'font-size': '11.5',
            'font-weight': '700'
          });
          expLabel.textContent = '▲ Cert Expires ' + leaf.notAfter.slice(0, 10) + (breaksInChrome ? ' (Past Cutoff!)' : '');
          svg.appendChild(expLabel);
        }
      }

      box.appendChild(svg);
    }

    // --- Tab 3: Technical Details & Recommendations ---
    function renderTechnicalTab(d) {
      const matrix = document.getElementById('complianceMatrix');
      matrix.replaceChildren();

      const leaf = d.certificates[0];
      const isPqKex = d.tls.isKeyExchangePqcReady && !d.tls.usesObsoleteDraftKyber;
      const checks = [
        {
          name: 'RFC 10024 Hybrid ML-KEM',
          badge: isPqKex ? ['PASS', 'ok'] : d.tls.usesObsoleteDraftKyber ? ['OBSOLETE DRAFT', 'warn'] : ['MISSING', 'err'],
          detail: isPqKex
            ? 'Negotiated ' + d.tls.keyExchangeGroupName + ' (0x' + (d.tls.keyExchangeGroupCode || 0).toString(16) + ') over TLS 1.3.'
            : 'Server negotiated ' + (d.tls.keyExchangeGroupName || 'no PQ group') + '.'
        },
        {
          name: 'Chrome Mar 15, 2027 CA Policy',
          badge: d.chromeP256Policy.verdict === 'not-affected'
            ? ['COMPLIANT', 'ok']
            : d.chromeP256Policy.currentCertLivesPastDeadline ? ['FAILS MAR 15', 'err'] : ['ROTATE CA', 'warn'],
          detail: d.chromeP256Policy.impactedCaCertificates.length > 0
            ? 'Impacted P-256 CA(s): ' + d.chromeP256Policy.impactedCaCertificates.map((c) => c.commonName).join(', ')
            : '0 Intermediate or Root CAs use ECDSA P-256 (secp256r1).'
        },
        {
          name: 'NSA CNSA 1.0 CA Baseline',
          badge: d.chromeP256Policy.caChainIsCnsa10Compliant ? ['COMPLIANT', 'ok'] : ['BELOW CNSA 1.0', 'neutral'],
          detail: d.chromeP256Policy.caChainIsCnsa10Compliant
            ? 'All CAs use ECDSA P-384+ / RSA-3072+ (or PQC) with SHA-384+.'
            : 'CA hierarchy includes P-256, RSA-2048, or SHA-256 signatures.'
        },
        {
          name: 'NIST PQC Auth / Chrome CQRP',
          badge: d.chainPqc.isAllPqcReady ? ['FULL PQC', 'ok'] : d.leafPqc.isMerkleTreeCert ? ['MTC TRIAL', 'violet'] : ['CLASSICAL', 'neutral'],
          detail: d.leafPqc.isMerkleTreeCert
            ? 'Uses Merkle Tree Certificate inclusion proof.'
            : 'Uses traditional X.509 classical signatures (CQRP MTCs launch in 2027).'
        },
        {
          name: 'Grover 256-Bit Symmetric AEAD',
          badge: d.tls.cipherIs256BitGroverResistant ? ['256-BIT KEY', 'ok'] : ['128-BIT KEY', 'neutral'],
          detail: 'Cipher: ' + (d.tls.cipherSuiteName || 'Unknown')
        },
        {
          name: 'SC-081 / MTC Short-Lived Agility',
          badge: leaf && leaf.validityDaysTotal !== null && leaf.validityDaysTotal <= 47
            ? ['<= 47 DAYS', 'ok']
            : d.leafPqc.shortLivedAcmeReady ? ['<= 90 DAYS', 'info'] : ['> 90 DAYS', 'warn'],
          detail: leaf && leaf.validityDaysTotal !== null
            ? 'Leaf lifetime is ' + leaf.validityDaysTotal + ' days (MTCs enforce 7d or 47d via ACME).'
            : 'Validity period unavailable.'
        }
      ];

      for (const item of checks) {
        const tile = el('div', 'matrix-tile');
        const top = el('div', 'matrix-top');
        top.appendChild(el('span', 'matrix-name', item.name));
        const b = el('span');
        setBadge(b, item.badge[0], item.badge[1]);
        top.appendChild(b);
        tile.appendChild(top);
        tile.appendChild(el('p', 'matrix-detail', item.detail));
        matrix.appendChild(tile);
      }

      const fmtHex = (n) => (n !== null && n !== undefined ? '0x' + n.toString(16).padStart(4, '0') : '');

      renderKv(document.getElementById('techTlsKv'), [
        [
          'Inspection Mode',
          d.inspectionMode === 'direct-tls'
            ? 'Direct Raw TCP/TLS Socket (cloudflare:sockets)'
            : d.inspectionMode === 'container-tls-relay'
              ? 'Live TLS 1.3 via Cloudflare Container Relay (lite / scratch)'
              : 'Cloudflare Edge HTTPS Probe + CT + AIA (Fallback)'
        ],
        ['TLS Protocol', d.tls.protocolVersion + (d.tls.protocolVersionCode ? ' (' + fmtHex(d.tls.protocolVersionCode) + ')' : '')],
        ['Cipher Suite', (d.tls.cipherSuiteName || 'N/A') + (d.tls.cipherSuiteCode ? ' (' + fmtHex(d.tls.cipherSuiteCode) + ')' : '')],
        ['NamedGroup (KEX)', (d.tls.keyExchangeGroupName || 'N/A') + (d.tls.keyExchangeGroupCode ? ' (' + fmtHex(d.tls.keyExchangeGroupCode) + ')' : '')],
        ['KEX Quantum Class', d.tls.keyExchangeQuantumCategory.toUpperCase()],
        ['HelloRetryRequest', d.tls.helloRetryRequestUsed ? 'Yes (2-RTT HRR negotiated)' : 'No (1-RTT handshake)'],
        ['PQ ClientHello Bug', d.tls.pqClientHelloIntoleranceDetected ? 'DETECTED (Drops >1.2KB PQ ClientHello)' : 'None (Clean multi-packet handling)'],
        ['CertificateVerify', (d.tls.handshakeSignatureSchemeName || 'N/A') + (d.tls.handshakeSignatureSchemeCode ? ' (' + fmtHex(d.tls.handshakeSignatureSchemeCode) + ')' : '')],
        ['ALPN Negotiated', d.tls.alpnProtocol || 'None'],
        ['OCSP / CT SCT', 'OCSP Stapled: ' + (d.tls.ocspStapled ? 'Yes' : 'No') + ' · SCT Present: ' + (d.tls.sctExtensionPresent ? 'Yes' : 'No')],
        ['TLS Trust Anchors', d.tls.supportsTlsTrustAnchors ? (d.tls.serverAdvertisedTrustAnchorIds.join(', ') || 'Supported (0xca34)') : 'Not advertised']
      ]);

      renderKv(document.getElementById('techDnsKv'), [
        ['Target Hostname', d.hostname + ':' + d.port],
        ['Resolved IPv4 (A)', d.dns.resolvedIpv4.length > 0 ? d.dns.resolvedIpv4.join(', ') : 'None'],
        ['Resolved IPv6 (AAAA)', d.dns.resolvedIpv6.length > 0 ? d.dns.resolvedIpv6.join(', ') : 'None'],
        ['Cloudflare Anycast', d.dns.isCloudflareEdge ? 'Yes (Cloudflare Edge Network)' : 'No (Direct / Third-Party Edge)'],
        ['DNS HTTPS (Type 65)', d.dns.httpsRecordPresent ? 'Present' : 'Not published'],
        ['HTTP/3 (QUIC) Hint', d.dns.advertisesHttp3 ? 'Advertised (alpn=h3)' : 'Not advertised in DNS'],
        ['Encrypted ClientHello', d.dns.advertisesEch ? 'Advertised (ECH config present)' : 'Not advertised in DNS'],
        ['Server Leaf P-256 Key', d.chromeP256Policy.leafUsesP256Key ? 'Yes (Chrome recommends future P-384/PQC rotation)' : 'No']
      ]);

      const recList = document.getElementById('recList');
      recList.replaceChildren();
      for (const r of (d.recommendations || [])) {
        const item = el('div', 'rec-item ' + r.priority);
        item.appendChild(el('p', 'rec-title', '[' + r.priority.toUpperCase() + '] ' + r.title));
        item.appendChild(el('p', 'rec-detail', r.detail));
        recList.appendChild(item);
      }
    }

    // --- Tab 4: Certificate Chain ---
    function renderCertificateChainTab(d) {
      document.getElementById('chainCountPill').textContent = String(d.certificates.length);
      const chainList = document.getElementById('chainList');
      chainList.replaceChildren();

      for (const cert of d.certificates) {
        const isImpactedCa = cert.role !== 'leaf' && cert.publicKey.isP256;
        const card = el('div', 'cert-card' + (isImpactedCa ? ' p256-ca' : ''));
        card.id = 'cert-card-' + cert.index;

        const top = el('div', 'cert-top');
        top.appendChild(
          el('div', 'cert-heading', '#' + cert.index + ' ' + cert.role.toUpperCase() + ' — ' + (cert.commonName || cert.subject))
        );

        const badges = el('div', 'meta-pills');
        const srcLabel =
          cert.source === 'tls-handshake' ? 'Sent in TLS Handshake' :
          cert.source === 'aia-fetched' ? 'Fetched via AIA caIssuers' :
          cert.source === 'ct-log' ? 'Certificate Transparency' :
          cert.source === 'chrome-root-store' ? 'Chrome Root Store (Omitted on Wire)' :
          'Deduced from Issuer Signature';
        badges.appendChild(el('span', 'badge neutral', srcLabel));
        badges.appendChild(
          el(
            'span',
            'badge ' + (cert.certPqcStatus === 'ready' ? 'ok' : cert.certPqcStatus === 'partial' ? 'violet' : 'info'),
            cert.certPqcStatus === 'ready' ? 'PQC Key & Auth' : cert.certPqcStatus === 'partial' ? 'Transitional PQC' : 'Classical Crypto'
          )
        );
        if (isImpactedCa) {
          badges.appendChild(el('span', 'badge err', 'Chrome Mar 2027 Distrusted P-256 CA'));
        } else if (cert.role !== 'leaf' && cert.publicKey.isCnsa10Compliant) {
          badges.appendChild(el('span', 'badge ok', 'CNSA 1.0 CA Key'));
        }
        if (cert.sha256Fingerprint) {
          const copyFpBtn = el('button', 'ghost-btn', 'Copy SHA-256');
          copyFpBtn.type = 'button';
          copyFpBtn.addEventListener('click', () => copyToClipboard(cert.sha256Fingerprint, copyFpBtn, 'Copy SHA-256'));
          badges.appendChild(copyFpBtn);
        }
        top.appendChild(badges);
        card.appendChild(top);

        const mtc = cert.signature.mtcProof;
        const mtcDetail = mtc
          ? mtc.mode + ' · subtree [' + mtc.subtreeStart + ', ' + mtc.subtreeEnd + ') · ' + mtc.inclusionProofHashes + ' hashes · cosigners: ' +
            (mtc.cosigners.length > 0 ? mtc.cosigners.map((c) => (c.operatorName || c.cosignerId)).join(', ') : 'predistributed landmark')
          : null;

        const kv = el('div', 'kv-list');
        renderKv(kv, [
          ['Subject DN', cert.subject],
          ['Issuer DN', cert.issuer],
          ['Public Key', cert.publicKey.displaySummary],
          ['Public Key OID', (cert.publicKey.curveOid ? cert.publicKey.algorithmOid + ' / ' + cert.publicKey.curveOid : cert.publicKey.algorithmOid)],
          ['Quantum Security', cert.publicKey.quantumSecurityCategory ? 'NIST PQC Category ' + cert.publicKey.quantumSecurityCategory : '0 bits (Broken by Shor\\'s algorithm)'],
          ['Signature / Proof', cert.signature.algorithmName + ' (' + cert.signature.algorithmOid + ')'],
          ['MTC Proof Details', mtcDetail],
          ['Validity (UTC)', cert.notBefore && cert.notAfter ? (cert.notBefore + ' → ' + cert.notAfter + ' (' + cert.validityDaysTotal + 'd total, ' + cert.daysUntilExpiry + 'd remaining)') : null],
          ['Serial Number', cert.serialNumberHex],
          ['Subject Key ID (SKI)', cert.subjectKeyIdentifier],
          ['Authority Key ID (AKI)', cert.authorityKeyIdentifier],
          ['AIA caIssuers', cert.aiaCaIssuersUrls.length > 0 ? cert.aiaCaIssuersUrls.join(', ') : null],
          ['Embedded CT SCTs', cert.sctCount > 0 ? String(cert.sctCount) : null],
          ['Subject Alt Names', cert.sanDnsNames.length > 0 ? cert.sanDnsNames.slice(0, 12).join(', ') + (cert.sanDnsNames.length > 12 ? ' (+' + (cert.sanDnsNames.length - 12) + ' more)' : '') : null],
          ['SHA-256 Fingerprint', cert.sha256Fingerprint]
        ]);
        card.appendChild(kv);
        chainList.appendChild(card);
      }
    }

    // --- Tab 5: Raw Output & JSON ---
    function renderRawTab(d) {
      const apiUrl =
        window.location.origin +
        '/api/check?host=' +
        encodeURIComponent(d.hostname) +
        (d.port !== 443 ? '&port=' + encodeURIComponent(String(d.port)) : '');
      document.getElementById('rawCurl').textContent = 'curl -s "' + apiUrl + '" | jq .';
      document.getElementById('rawOpenSsl').textContent = d.output;
      document.getElementById('rawJson').textContent = JSON.stringify(d, null, 2);
    }

    function renderFullReport(d) {
      document.body.setAttribute('data-has-report', 'true');
      if (d.inspectionNote) {
        modeNoteBox.textContent = d.inspectionNote;
        modeNoteBox.hidden = false;
      }

      const isPqKex = d.tls.protocolVersion === 'TLS 1.3' && d.tls.isKeyExchangePqcReady && !d.tls.usesObsoleteDraftKyber;
      let friendlyTitle = '';
      let friendlySummary = '';
      let heroTone = 'info';

      if (isPqKex && d.leafPqc.isPqcReady && d.chainPqc.isAllPqcReady && !d.chromeP256Policy.affected) {
        friendlyTitle = 'Fully Quantum-Ready & Safe for Chrome 2027';
        friendlySummary = 'Both visitor traffic encryption and website certificates use next-generation quantum-safe cryptography.';
        heroTone = 'ok';
      } else if (isPqKex && !d.chromeP256Policy.affected) {
        friendlyTitle = 'Good Standing — Traffic is Quantum-Safe & Ready for Chrome 2027';
        friendlySummary = 'Visitor connections are protected against quantum eavesdropping today, and Chrome will continue trusting this site past March 15, 2027.';
        heroTone = 'ok';
      } else if (isPqKex && d.chromeP256Policy.affected) {
        friendlyTitle = d.chromeP256Policy.currentCertLivesPastDeadline
          ? 'Action Needed — Replace Certificate Before March 15, 2027'
          : 'Heads Up — Certificate Provider Needs Updating Before March 2027';
        friendlySummary = 'Visitor traffic encryption is quantum-safe today, but this site chains to an older authority type that Google Chrome retires on March 15, 2027.';
        heroTone = d.chromeP256Policy.currentCertLivesPastDeadline ? 'err' : 'warn';
      } else if (!isPqKex && !d.chromeP256Policy.affected) {
        friendlyTitle = 'Safe for Chrome 2027, But Uses Older Pre-Quantum Encryption';
        friendlySummary = 'Chrome will keep trusting this site in 2027, but visitor connections are not yet protected against quantum recording.';
        heroTone = 'warn';
      } else {
        friendlyTitle = 'Needs Attention — Pre-Quantum Encryption & Chrome 2027 Update';
        friendlySummary = 'This site uses older connection encryption and a certificate authority type that Chrome retires on March 15, 2027.';
        heroTone = 'err';
      }

      document.body.setAttribute('data-tone', heroTone);

      const heroCard = document.getElementById('heroCard');
      heroCard.className = 'hero-card ' + heroTone;
      document.getElementById('heroHost').textContent = d.hostname + (d.port !== 443 ? ':' + d.port : '') + ' · Checked in ' + d.durationMs + ' ms';
      document.getElementById('heroTitle').textContent = friendlyTitle;
      document.getElementById('heroSummary').textContent = friendlySummary;

      renderReadinessDonut(d);
      renderChainPieChart(d);
      renderSimpleSummaryTab(d);
      renderTrustJourneyFlow(d);
      renderRoadmapTimeline(d);
      renderTechnicalTab(d);
      renderCertificateChainTab(d);
      renderRawTab(d);

      reportRoot.hidden = false;
    }

    async function runCheck(rawHost, forceRefresh) {
      const host = rawHost.trim();
      if (!host) return;
      lastInspectedHost = host;

      submitBtn.disabled = true;
      submitBtn.textContent = 'Checking...';
      errorBox.hidden = true;
      errorBox.textContent = '';
      modeNoteBox.hidden = true;
      modeNoteBox.textContent = '';
      document.getElementById('loadingTarget').textContent = 'Checking ' + host + '...';
      loadingPanel.hidden = false;

      try {
        const qs = new URLSearchParams({ host });
        if (forceRefresh) qs.set('refresh', '1');
        const nextUrl = new URL(window.location.href);
        nextUrl.searchParams.set('host', host);
        window.history.replaceState(null, '', nextUrl.toString());

        const res = await fetch('/api/check?' + qs.toString());
        const data = await res.json();

        if (!res.ok || data.error) {
          reportRoot.hidden = true;
          document.body.setAttribute('data-tone', 'err');
          errorBox.textContent = data.error || ('Check failed with HTTP ' + res.status);
          errorBox.hidden = false;
          return;
        }

        renderFullReport(data);
      } catch (err) {
        reportRoot.hidden = true;
        document.body.setAttribute('data-tone', 'err');
        errorBox.textContent = err instanceof Error ? err.message : String(err);
        errorBox.hidden = false;
      } finally {
        loadingPanel.hidden = true;
        submitBtn.disabled = false;
        submitBtn.textContent = 'Check Website';
      }
    }

    form.addEventListener('submit', (e) => {
      e.preventDefault();
      runCheck(input.value, false);
    });

    rescanBtn.addEventListener('click', () => {
      if (lastInspectedHost || input.value.trim()) {
        runCheck(input.value.trim() || lastInspectedHost, true);
      }
    });

    for (const chip of document.querySelectorAll('.chip-btn')) {
      chip.addEventListener('click', () => {
        const h = chip.getAttribute('data-host') || '';
        input.value = h;
        runCheck(h, false);
      });
    }

    for (const jumpBtn of document.querySelectorAll('[data-jump-tab]')) {
      jumpBtn.addEventListener('click', () => {
        activateTab(jumpBtn.getAttribute('data-jump-tab'), true);
        document.getElementById('tabBar').scrollIntoView({ behavior: 'smooth', block: 'nearest' });
      });
    }

    copyLinkBtn.addEventListener('click', () => {
      copyToClipboard(window.location.href, copyLinkBtn, 'Share');
    });
    document.getElementById('copyCurlBtn').addEventListener('click', (e) => {
      copyToClipboard(document.getElementById('rawCurl').textContent || '', e.currentTarget, 'Copy Command');
    });
    document.getElementById('copyOpenSslBtn').addEventListener('click', (e) => {
      copyToClipboard(document.getElementById('rawOpenSsl').textContent || '', e.currentTarget, 'Copy OpenSSL Text');
    });
    document.getElementById('copyJsonBtn').addEventListener('click', (e) => {
      copyToClipboard(document.getElementById('rawJson').textContent || '', e.currentTarget, 'Copy JSON');
    });

    // Restore hash tab & auto-run ?host= query param on page load
    const hashMatch = /tab=(overview|visual|technical|chain|raw)/.exec(window.location.hash);
    if (hashMatch) {
      activateTab(hashMatch[1], false);
    }
    const initialHost = new URLSearchParams(window.location.search).get('host');
    if (initialHost) {
      input.value = initialHost;
      runCheck(initialHost, false);
    }
`;
}
