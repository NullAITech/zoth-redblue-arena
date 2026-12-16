import {
  dissectBinary,
  createSpecimen,
  evaluateSigma,
  transpileSigma,
  scanYara,
  buildAttackMatrix,
  exportNavigatorLayer,
  generateSandboxCompose,
  analyzeNetworkCapture,
  createNetSpecimen,
} from '/lib/engine.js';
import {
  SIGMA_PRESETS,
  YARA_PRESETS,
  TELEMETRY_PACKS,
  OPEN_SOURCE_STACK,
} from '/lib/presets.js';

const SOLANA_TIP = 'GG2eQbVh8ut1BK6j1A2tz7pSySdLpD38BgyEhGcxdXoK';
const NOTES_KEY = 'zoth-redblue-analyst-notes-v1';
const PURPLE_KEY = 'zoth-redblue-purple-outcomes-v1';

const state = {
  specimenId: 'pe64-packed-beacon',
  activeBytes: null,
  binaryReport: null,
  sigmaPresetId: SIGMA_PRESETS[0].id,
  telemetryPackId: TELEMETRY_PACKS[0].id,
  siemTarget: 'splunk',
  sigmaResult: null,
  yaraPresetId: YARA_PRESETS[0].id,
  yaraTargetMode: 'active-binary',
  yaraResult: null,
  netSpecimenId: 'pcap-c2-beacon',
  netRawBytes: null,
  netFilename: 'specimen_c2_beacon_dns_tunnel.pcap',
  netMime: 'application/vnd.tcpdump.pcap',
  netReport: null,
  netRuleMode: 'sigma',
  purpleOutcomes: loadJson(PURPLE_KEY, {}),
  selectedTechId: 'T1055',
  composeProfile: 'purple-loopback-lab',
  hostInventory: null,
  hostTelemetry: null,
};

function loadJson(key, fallback) {
  try {
    const raw = localStorage.getItem(key);
    return raw ? JSON.parse(raw) : fallback;
  } catch {
    return fallback;
  }
}

function saveJson(key, val) {
  try {
    localStorage.setItem(key, JSON.stringify(val));
  } catch { /* ignore */ }
}

function toast(msg) {
  const el = document.getElementById('toast');
  if (!el) return;
  el.textContent = msg;
  el.classList.add('show');
  clearTimeout(toast._t);
  toast._t = setTimeout(() => el.classList.remove('show'), 2400);
}

async function copyText(str, label = 'Copied') {
  try {
    await navigator.clipboard.writeText(str);
  } catch {
    const ta = document.createElement('textarea');
    ta.value = str;
    ta.style.position = 'fixed';
    ta.style.opacity = '0';
    document.body.appendChild(ta);
    ta.select();
    document.execCommand('copy');
    ta.remove();
  }
  toast(label);
}

function downloadFile(content, filename, mime = 'text/plain') {
  const blob = new Blob([content], { type: mime });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 500);
  toast(`Downloaded ${filename}`);
}

function esc(s) {
  return String(s ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

// ---------------------------------------------------------------------------
// THEME & EMBED MODE
// ---------------------------------------------------------------------------
function initTheme() {
  const params = new URLSearchParams(location.search);
  if (params.get('embed') === '1') {
    document.body.classList.add('embed-mode');
  }
  const urlTheme = params.get('theme');
  const saved = urlTheme || localStorage.getItem('zoth-redblue-theme') || 'dark';
  applyTheme(saved === 'light' ? 'light' : 'dark');
  document.getElementById('btn-theme')?.addEventListener('click', () => {
    const next = document.documentElement.dataset.theme === 'dark' ? 'light' : 'dark';
    applyTheme(next);
    localStorage.setItem('zoth-redblue-theme', next);
    drawBeaconTimeline();
  });
}

function applyTheme(mode) {
  document.documentElement.dataset.theme = mode;
  const btn = document.getElementById('btn-theme');
  if (btn) btn.textContent = mode === 'dark' ? 'Light Mode' : 'Dark Mode';
}

// ---------------------------------------------------------------------------
// DUAL-CHANNEL APERTURE SEAM CANVAS (Red Offensive <-> Blue Defensive)
// ---------------------------------------------------------------------------
function initSeamCanvas() {
  const canvas = document.getElementById('seam-canvas');
  if (!canvas) return;
  const ctx = canvas.getContext('2d');
  const reduced = window.matchMedia('(prefers-reduced-motion: reduce)').matches;
  let frame = 0;

  const resize = () => {
    const r = canvas.parentElement.getBoundingClientRect();
    canvas.width = Math.max(320, Math.floor(r.width));
    canvas.height = Math.max(120, Math.floor(r.height));
  };
  resize();
  window.addEventListener('resize', resize);

  const draw = () => {
    const { width: w, height: h } = canvas;
    ctx.clearRect(0, 0, w, h);
    const t = frame * 0.014;
    const isLight = document.documentElement.dataset.theme === 'light';

    // Subtle coordinate grid
    ctx.strokeStyle = isLight ? 'rgba(16,24,40,0.06)' : 'rgba(255,255,255,0.04)';
    ctx.lineWidth = 1;
    for (let x = 0; x < w; x += 48) {
      ctx.beginPath();
      ctx.moveTo(x, 0);
      ctx.lineTo(x, h);
      ctx.stroke();
    }

    // Crimson offensive wave (left-biased) + Cobalt defensive wave (right-biased)
    const drawWave = (color, amp, freq, phase) => {
      ctx.beginPath();
      for (let x = 0; x <= w; x += 8) {
        const y = h * 0.42 + Math.sin(x * freq + t + phase) * amp * Math.cos(x * 0.002 - t * 0.5);
        if (x === 0) ctx.moveTo(x, y);
        else ctx.lineTo(x, y);
      }
      ctx.strokeStyle = color;
      ctx.lineWidth = 1.5;
      ctx.stroke();
    };
    drawWave(isLight ? 'rgba(185,28,28,0.55)' : 'rgba(239,68,68,0.65)', 18, 0.012, 0);
    drawWave(isLight ? 'rgba(3,105,161,0.55)' : 'rgba(56,189,248,0.65)', 18, 0.012, Math.PI);

    // Gold central seam hairline
    ctx.strokeStyle = isLight ? 'rgba(140,101,8,0.5)' : 'rgba(212,175,55,0.55)';
    ctx.beginPath();
    ctx.moveTo(0, h * 0.42);
    ctx.lineTo(w, h * 0.42);
    ctx.stroke();

    frame++;
    if (!reduced) requestAnimationFrame(draw);
  };
  draw();
}

// ---------------------------------------------------------------------------
// TAB 1: PE/ELF BINARY DISSECTOR
// ---------------------------------------------------------------------------
function loadSpecimen(id) {
  state.specimenId = id;
  const spec = createSpecimen(id);
  state.activeBytes = spec.bytes;
  state.binaryReport = dissectBinary(spec.bytes, spec.filename);
  document.querySelectorAll('[data-specimen]').forEach((b) => {
    b.classList.toggle('active', b.dataset.specimen === id);
  });
  renderDissector();
  runYaraScan();
  renderMatrix();
}

function loadCustomFile(file) {
  if (!file) return;
  if (file.size > 24 * 1024 * 1024) {
    toast('File exceeds 24 MB browser-local analysis limit');
    return;
  }
  const reader = new FileReader();
  reader.onload = () => {
    const bytes = new Uint8Array(reader.result);
    state.specimenId = 'custom';
    state.activeBytes = bytes;
    state.binaryReport = dissectBinary(bytes, file.name);
    document.querySelectorAll('[data-specimen]').forEach((b) => b.classList.remove('active'));
    renderDissector();
    runYaraScan();
    renderMatrix();
    toast(`Dissected ${file.name} (${bytes.length.toLocaleString()} bytes locally)`);
  };
  reader.readAsArrayBuffer(file);
}

function renderDissector() {
  const r = state.binaryReport;
  if (!r) return;

  document.getElementById('kpi-format').textContent = r.format.split(' ')[0];
  document.getElementById('kpi-entropy').textContent = `Entropy ${r.overallEntropy.toFixed(2)} b/B`;
  document.getElementById('kpi-risk').textContent = `${r.riskScore} / 100`;
  document.getElementById('kpi-caps').textContent = `${r.capabilities.length} CAPA hits`;

  document.getElementById('bin-filename').textContent = r.filename;
  document.getElementById('binary-summary-meta').textContent =
    `Active: ${r.filename} · ${r.sizeBytes.toLocaleString()} B · FNV ${r.fingerprint}`;

  const verdictEl = document.getElementById('bin-verdict');
  verdictEl.textContent = r.verdict;
  verdictEl.className = `verdict-badge ${r.verdict === 'HIGH_RISK' ? 'high' : r.verdict === 'SUSPICIOUS' ? 'warn' : 'ok'}`;

  const kvs = [
    ['Format', r.format],
    ['Architecture', r.architecture],
    ['Subsystem / Type', r.subsystem],
    ['Entry Point', r.entryPoint],
    ['File Size', `${r.sizeBytes.toLocaleString()} bytes`],
    ['Overall Entropy', `${r.overallEntropy.toFixed(4)} bits/byte`],
    ['Fingerprint', r.fingerprint],
    ['Extracted Strings', `${r.stringsCount}`],
  ];
  document.getElementById('bin-kv-grid').innerHTML = kvs
    .map(([k, v]) => `<div class="kv-item"><span class="kv-k">${esc(k)}</span><span class="kv-v">${esc(v)}</span></div>`)
    .join('');

  document.getElementById('bin-mitigations').innerHTML = Object.entries(r.mitigations || {})
    .map(([k, v]) => `<span class="mit-tag ${v ? 'on' : 'off'}">${esc(k)}: ${v ? 'ON' : 'OFF'}</span>`)
    .join('');

  document.getElementById('bin-cap-count').textContent = `${r.capabilities.length} matched`;
  document.getElementById('bin-capabilities').innerHTML = r.capabilities.length
    ? r.capabilities
        .map(
          (c) => `
      <div class="cap-item ${esc(c.severity)}">
        <div class="cap-top">
          <span>${esc(c.name)}</span>
          <span class="mono-pill">${esc(c.techniques.join(', '))}</span>
        </div>
        <div class="cap-meta">Evidence: ${esc(c.evidence.join(' · '))}</div>
      </div>`
        )
        .join('')
    : '<div class="match-item clean"><div class="cap-top">No suspicious capability patterns triggered</div><div class="cap-meta">Baseline clean static profile</div></div>';

  document.getElementById('bin-imports').innerHTML = r.imports?.length
    ? r.imports
        .map(
          (imp) => `<div class="imp-lib"><strong>${esc(imp.library)}</strong><div class="cap-meta">${esc(imp.functions.join(', ') || 'No named thunks')}</div></div>`
        )
        .join('')
    : '<div class="imp-lib"><strong>No PE Import Directory</strong><div class="cap-meta">ELF dynamic symbols &amp; syscall markers are shown in Strings / Capabilities.</div></div>';

  // Sections
  document.getElementById('bin-sec-count').textContent = `${r.sections.length} sections`;
  document.getElementById('bin-sections-body').innerHTML = r.sections
    .map((s) => {
      const pct = Math.min(100, Math.round((s.entropy / 8) * 100));
      const flag = s.rwx ? 'RWX' : s.packedSuspicion ? 'HIGH-H' : 'OK';
      return `<tr>
        <td>${esc(s.name)}</td>
        <td>${esc(s.vaddr)}</td>
        <td>${s.rawSize.toLocaleString()}</td>
        <td>${esc(s.perm)}</td>
        <td><span class="entropy-bar"><span class="entropy-track"><span class="entropy-fill ${s.entropy >= 7 ? 'high' : ''}" style="width:${pct}%"></span></span>${s.entropy.toFixed(2)}</span></td>
        <td><span class="mono-pill">${flag}</span></td>
      </tr>`;
    })
    .join('');

  renderStringsTable();
  document.getElementById('bin-hex-box').textContent = r.hexPreview;

  // Load saved analyst notes for this fingerprint
  const notesMap = loadJson(NOTES_KEY, {});
  const ta = document.getElementById('analyst-notes');
  if (ta) ta.value = notesMap[r.fingerprint] || '';
}

function renderStringsTable() {
  const r = state.binaryReport;
  if (!r) return;
  const q = (document.getElementById('string-filter')?.value || '').trim().toLowerCase();
  const list = q
    ? r.strings.filter((s) => s.value.toLowerCase().includes(q) || s.tag.toLowerCase().includes(q))
    : r.strings;
  document.getElementById('bin-strings-body').innerHTML = list
    .slice(0, 120)
    .map(
      (s) => `<tr>
      <td>0x${s.offset.toString(16)}</td>
      <td><span class="mono-pill">${esc(s.tag)}</span></td>
      <td>${esc(s.encoding)}</td>
      <td>${esc(s.value)}</td>
    </tr>`
    )
    .join('') || '<tr><td colspan="4">No strings match current filter.</td></tr>';
}

// ---------------------------------------------------------------------------
// TAB 2: SIGMA & YARA DETECTION FORGE
// ---------------------------------------------------------------------------
function initForgeUI() {
  const sRow = document.getElementById('sigma-preset-row');
  sRow.innerHTML = SIGMA_PRESETS.map(
    (p, i) => `<button type="button" class="chip-btn ${i === 0 ? 'active' : ''}" data-sigma-preset="${esc(p.id)}">${esc(p.name)}</button>`
  ).join('');
  sRow.addEventListener('click', (e) => {
    const btn = e.target.closest('[data-sigma-preset]');
    if (!btn) return;
    const p = SIGMA_PRESETS.find((x) => x.id === btn.dataset.sigmaPreset);
    if (!p) return;
    state.sigmaPresetId = p.id;
    document.getElementById('sigma-editor').value = p.yaml;
    sRow.querySelectorAll('.chip-btn').forEach((b) => b.classList.toggle('active', b === btn));
    runSigmaEval();
  });

  const tSel = document.getElementById('telemetry-select');
  tSel.innerHTML = TELEMETRY_PACKS.map((tp) => `<option value="${esc(tp.id)}">${esc(tp.name)}</option>`).join('');
  tSel.addEventListener('change', () => {
    state.telemetryPackId = tSel.value;
    runSigmaEval();
  });

  document.getElementById('sigma-editor').value = SIGMA_PRESETS[0].yaml;

  document.querySelectorAll('[data-siem]').forEach((btn) => {
    btn.addEventListener('click', () => {
      state.siemTarget = btn.dataset.siem;
      document.querySelectorAll('[data-siem]').forEach((b) => b.classList.toggle('active', b === btn));
      renderSiemTranspile();
    });
  });

  // YARA presets
  const yRow = document.getElementById('yara-preset-row');
  yRow.innerHTML = YARA_PRESETS.map(
    (p, i) => `<button type="button" class="chip-btn ${i === 0 ? 'active' : ''}" data-yara-preset="${esc(p.id)}">${esc(p.name)}</button>`
  ).join('');
  yRow.addEventListener('click', (e) => {
    const btn = e.target.closest('[data-yara-preset]');
    if (!btn) return;
    const p = YARA_PRESETS.find((x) => x.id === btn.dataset.yaraPreset);
    if (!p) return;
    state.yaraPresetId = p.id;
    document.getElementById('yara-editor').value = p.rule;
    yRow.querySelectorAll('.chip-btn').forEach((b) => b.classList.toggle('active', b === btn));
    runYaraScan();
  });

  document.getElementById('yara-editor').value = YARA_PRESETS[0].rule;
  document.getElementById('yara-target-mode').addEventListener('change', (e) => {
    state.yaraTargetMode = e.target.value;
    document.getElementById('yara-custom-wrap').classList.toggle('hidden', state.yaraTargetMode !== 'custom-text');
    runYaraScan();
  });
}

function runSigmaEval() {
  const yaml = document.getElementById('sigma-editor').value;
  const pack = TELEMETRY_PACKS.find((p) => p.id === state.telemetryPackId) || TELEMETRY_PACKS[0];
  const res = evaluateSigma(yaml, pack.events);
  state.sigmaResult = res;

  const badge = document.getElementById('sigma-status-badge');
  badge.textContent = res.rule.errors.length ? `ERR (${res.rule.errors.length})` : `${res.rule.level.toUpperCase()} · VALID`;

  document.getElementById('sigma-match-summary').textContent =
    `${res.matchCount} / ${res.totalEvents} matched · ${res.metrics.precision}% precision (FP: ${res.metrics.falsePositives})`;
  document.getElementById('kpi-detections').textContent = `${res.matchCount} Sigma ${res.matchCount === 1 ? 'hit' : 'hits'}`;
  document.getElementById('kpi-precision').textContent = `${res.metrics.precision}% precision`;

  const listEl = document.getElementById('sigma-matches-list');
  if (res.rule.errors.length) {
    listEl.innerHTML = `<div class="match-item"><div class="cap-top">Rule Validation Errors</div><div class="cap-meta">${esc(res.rule.errors.join(' | '))}</div></div>`;
  } else if (res.matches.length === 0) {
    listEl.innerHTML = `<div class="match-item clean"><div class="cap-top">0 events matched in "${esc(pack.name)}"</div><div class="cap-meta">Try another preset or switch telemetry pack.</div></div>`;
  } else {
    listEl.innerHTML = res.matches
      .map(
        (m) => `
      <div class="match-item blue">
        <div class="cap-top">
          <span>[${esc(m.event.Host)}] ${esc(m.event.Image)}</span>
          <span class="mono-pill">Fields: ${esc(m.matchedFields.join(', '))}</span>
        </div>
        <div class="cap-meta">CMD: ${esc(m.event.CommandLine)}</div>
        <div class="cap-meta">Parent: ${esc(m.event.ParentImage)} · User: ${esc(m.event.User)} · Ground Truth: ${m.event.expectedMalicious ? 'MALICIOUS (TP)' : 'BENIGN (FP)'}</div>
      </div>`
      )
      .join('');
  }

  renderSiemTranspile();
}

function renderSiemTranspile() {
  const yaml = document.getElementById('sigma-editor').value;
  document.getElementById('sigma-compiled-box').textContent = transpileSigma(yaml, state.siemTarget);
}

function getYaraTarget() {
  if (state.yaraTargetMode === 'custom-text') {
    return document.getElementById('yara-custom-payload').value;
  }
  return state.activeBytes || createSpecimen(state.specimenId).bytes;
}

function runYaraScan() {
  const src = document.getElementById('yara-editor').value;
  const target = getYaraTarget();
  const res = scanYara(src, target);
  state.yaraResult = res;

  const badge = document.getElementById('yara-verdict-badge');
  badge.textContent = res.errors.length ? 'SYNTAX ERR' : res.matched ? 'MATCHED' : 'NO MATCH';
  badge.className = `verdict-badge ${res.matched ? 'match' : res.errors.length ? 'warn' : 'clean'}`;
  document.getElementById('yara-bytes-pill').textContent = `${res.bytesScanned.toLocaleString()} bytes`;

  const box = document.getElementById('yara-results-box');
  if (res.errors.length) {
    box.innerHTML = `<div class="match-item"><div class="cap-top">YARA Parse Error</div><div class="cap-meta">${esc(res.errors.join(' | '))}</div></div>`;
    return;
  }
  box.innerHTML = `
    <div class="match-item ${res.matched ? '' : 'clean'}">
      <div class="cap-top">
        <span>${esc(res.rule)}</span>
        <span class="mono-pill">${res.matchedStringsCount} / ${res.totalStringsCount} strings hit</span>
      </div>
      <div class="cap-meta">ATT&amp;CK: ${esc((res.techniques || []).join(', ') || 'None')} · ${esc(res.meta.description || '')}</div>
    </div>
    ${res.matches
      .map(
        (m) => `<div class="match-item blue">
        <div class="cap-top"><span>${esc(m.id)} (${esc(m.type)})</span><span class="mono-pill">${m.count} hits</span></div>
        <div class="cap-meta">Pattern: ${esc(m.raw)} · Offsets: ${esc(m.offsets.join(', '))}</div>
      </div>`
      )
      .join('')}
  `;
}

function runFullYaraPack() {
  const target = getYaraTarget();
  const results = YARA_PRESETS.map((p) => scanYara(p.rule, target));
  const hitCount = results.filter((r) => r.matched).length;
  const badge = document.getElementById('yara-verdict-badge');
  badge.textContent = `${hitCount} / ${results.length} RULES HIT`;
  badge.className = `verdict-badge ${hitCount > 0 ? 'match' : 'clean'}`;
  document.getElementById('yara-results-box').innerHTML = results
    .map(
      (r) => `<div class="match-item ${r.matched ? '' : 'clean'}">
      <div class="cap-top">
        <span>${esc(r.rule)}</span>
        <span class="mono-pill">${r.matched ? 'MATCHED' : 'CLEAR'} (${r.matchedStringsCount}/${r.totalStringsCount})</span>
      </div>
      <div class="cap-meta">${r.matches.map((m) => `${m.id}@${m.offsets[0]}`).join(' · ') || 'No string indicators found'}</div>
    </div>`
    )
    .join('');
}

// ---------------------------------------------------------------------------
// TAB 3: PCAP / ZEEK FLOW & BEACON ANALYZER
// ---------------------------------------------------------------------------
function fmtBytes(n) {
  if (n >= 1024 * 1024) return `${(n / (1024 * 1024)).toFixed(2)} MB`;
  if (n >= 1024) return `${(n / 1024).toFixed(1)} KB`;
  return `${n} B`;
}

function loadNetSpecimen(id) {
  state.netSpecimenId = id;
  const spec = createNetSpecimen(id);
  state.netRawBytes = spec.bytes;
  state.netFilename = spec.filename;
  state.netMime = spec.mime;
  document.querySelectorAll('[data-net-specimen]').forEach((b) => {
    b.classList.toggle('active', b.dataset.netSpecimen === id);
  });
  runNetAnalysis(spec.bytes, spec.filename);
}

function loadCustomNetFile(file) {
  if (!file) return;
  if (file.size > 24 * 1024 * 1024) {
    toast('Capture exceeds 24 MB browser-local analysis limit.');
    return;
  }
  const reader = new FileReader();
  reader.onload = () => {
    const bytes = new Uint8Array(reader.result);
    state.netRawBytes = bytes;
    state.netFilename = file.name;
    state.netMime = 'application/octet-stream';
    document.querySelectorAll('[data-net-specimen]').forEach((b) => b.classList.remove('active'));
    runNetAnalysis(bytes, file.name);
    toast(`Dissected ${file.name} locally (${bytes.length.toLocaleString()} bytes)`);
  };
  reader.readAsArrayBuffer(file);
}

function runNetAnalysis(bytes, filename) {
  const rep = analyzeNetworkCapture(bytes, filename);
  state.netReport = rep;
  renderNetReport();
  renderMatrix();
}

function renderNetReport() {
  const r = state.netReport;
  if (!r) return;
  const s = r.summary;

  document.getElementById('net-summary-meta').textContent =
    `Active: ${r.filename} · ${r.sizeBytes.toLocaleString()} B · ${r.format}`;
  document.getElementById('net-filename').textContent = r.filename;
  const vb = document.getElementById('net-verdict');
  vb.textContent = s.verdict;
  vb.className = `verdict-badge ${s.riskScore >= 60 ? 'high' : s.riskScore >= 25 ? 'warn' : 'ok'}`;

  const kvPairs = [
    ['Format', r.format],
    ['Packets / Flows', `${s.packets.toLocaleString()} pkts · ${s.flows} flows`],
    ['Capture Volume', `${fmtBytes(s.totalBytes || 0)} (${s.spanSec || 0}s span)`],
    ['Risk / Beacons', `${s.riskScore}/100 · ${s.beaconsHigh} high beacon${s.beaconsHigh === 1 ? '' : 's'}`],
    ['DNS Tunnels / JA3', `${s.dnsTunnels} DNS suspect · ${s.ja3Suspicious || 0} JA3 hit${s.ja3Suspicious === 1 ? '' : 's'}`],
    ['ATT&CK Hits', r.mitreTechniques.join(', ') || 'None triggered'],
  ];
  document.getElementById('net-kv-grid').innerHTML = kvPairs
    .map(([k, v]) => `<div class="kv-item"><span class="kv-k">${esc(k)}</span><span class="kv-v">${esc(v)}</span></div>`)
    .join('');

  // Top beacon pill + timeline plot
  const topB = r.beacons[0];
  document.getElementById('net-beacon-top-pill').textContent = topB
    ? `Top RITA ${topB.score.toFixed(2)} · Δt ${topB.meanIntervalSec}s`
    : 'No periodic series';
  drawBeaconTimeline();

  // Findings
  document.getElementById('net-findings-count').textContent = `${r.findings.length} finding${r.findings.length === 1 ? '' : 's'}`;
  document.getElementById('net-findings-list').innerHTML = r.error
    ? `<div class="cap-item"><div class="cap-top"><span>Parse Error</span></div><div class="cap-meta">${esc(r.error)}</div></div>`
    : r.findings.length
      ? r.findings
          .map(
            (f) => `<div class="cap-item ${esc(f.severity)}">
            <div class="cap-top">
              <span>${esc(f.title)}</span>
              <span class="mono-pill">${esc(f.techniques.join(', ') || f.category)}</span>
            </div>
            <div class="cap-meta">${esc(f.evidence)}</div>
          </div>`
          )
          .join('')
      : '<div class="match-item clean"><div class="cap-top">No anomalous beacons, DNS tunnels, or sweeps detected</div><div class="cap-meta">Clean baseline network telemetry</div></div>';

  // Auto-synthesized rule box
  renderNetRuleBox();

  // Beacons table
  document.getElementById('net-beacons-count').textContent = `${r.beacons.length} candidate${r.beacons.length === 1 ? '' : 's'}`;
  document.getElementById('net-beacons-body').innerHTML = r.beacons.length
    ? r.beacons
        .map((b) => {
          const pct = Math.min(100, Math.round(b.score * 100));
          const isHigh = b.verdict === 'C2_BEACON_HIGH';
          return `<tr>
            <td>${esc(b.srcIp)} → ${esc(b.dstIp)}:${b.dstPort}</td>
            <td>${b.bursts}</td>
            <td>${b.meanIntervalSec}s</td>
            <td>${b.jitterPct}%</td>
            <td><span class="entropy-bar"><span class="entropy-track"><span class="entropy-fill ${isHigh ? 'high' : ''}" style="width:${pct}%"></span></span>${b.score.toFixed(2)}</span></td>
            <td><span class="mono-pill">${esc(b.verdict.replace(/_/g, ' '))}</span></td>
          </tr>`;
        })
        .join('')
    : '<tr><td colspan="6">Need ≥4 connection bursts per flow to score periodicity.</td></tr>';

  // DNS table
  document.getElementById('net-dns-count').textContent = `${r.dnsProfiles.length} domain${r.dnsProfiles.length === 1 ? '' : 's'}`;
  document.getElementById('net-dns-body').innerHTML = r.dnsProfiles.length
    ? r.dnsProfiles
        .map((d) => {
          const pct = Math.min(100, Math.round((d.avgSubEntropy / 5.5) * 100));
          const susp = d.verdict !== 'NORMAL_DNS';
          return `<tr>
            <td>${esc(d.baseDomain)}</td>
            <td>${d.queries}</td>
            <td>${d.uniqueSubdomains}</td>
            <td><span class="entropy-bar"><span class="entropy-track"><span class="entropy-fill ${susp ? 'high' : ''}" style="width:${pct}%"></span></span>${d.avgSubEntropy.toFixed(2)}</span></td>
            <td>${d.maxLabelLen}</td>
            <td><span class="mono-pill">${esc(d.verdict.replace(/_/g, ' '))}</span></td>
          </tr>`;
        })
        .join('')
    : '<tr><td colspan="6">No DNS queries parsed in this capture.</td></tr>';

  // TLS JA3 & HTTP cards
  const tlsTotal = r.tlsFingerprints.length;
  const httpTotal = r.httpRequests.length;
  document.getElementById('net-tls-count').textContent = `${tlsTotal} TLS · ${httpTotal} HTTP`;
  const tlsHtml = r.tlsFingerprints.map(
    (t) => `<div class="match-item ${t.severity === 'high' ? '' : t.severity === 'clean' ? 'clean' : 'blue'}">
      <div class="cap-top">
        <span>TLS SNI: ${esc(t.sni)} (${t.count}×)</span>
        <span class="mono-pill">JA3 ${esc(t.ja3Hash)}</span>
      </div>
      <div class="cap-meta">${esc(t.intelLabel)} · Target ${esc(t.dstIp)}:${t.dstPort}</div>
    </div>`
  );
  const httpHtml = r.httpRequests.slice(0, 6).map(
    (h) => `<div class="match-item ${h.suspicious ? '' : 'clean'}">
      <div class="cap-top">
        <span>HTTP ${esc(h.method)} ${esc(h.host)}${esc(h.uri.slice(0, 56))}</span>
        <span class="mono-pill">${esc(h.reason)}</span>
      </div>
      <div class="cap-meta">UA: ${esc(h.userAgent)} · URI H=${h.uriEntropy}</div>
    </div>`
  );
  document.getElementById('net-tls-list').innerHTML =
    [...tlsHtml, ...httpHtml].join('') ||
    '<div class="match-item clean"><div class="cap-top">No TLS ClientHello or HTTP plaintext requests found</div><div class="cap-meta">Encrypted payloads or pure L4 flow records only.</div></div>';

  renderNetFlowsTable();
}

function renderNetRuleBox() {
  const r = state.netReport;
  if (!r) return;
  const text = state.netRuleMode === 'suricata' ? r.generatedRules.suricata : r.generatedRules.sigma;
  document.getElementById('net-rule-box').textContent = text;
}

function renderNetFlowsTable() {
  const r = state.netReport;
  if (!r) return;
  const q = (document.getElementById('net-flow-filter')?.value || '').trim().toLowerCase();
  const list = q
    ? r.flows.filter(
        (f) =>
          f.srcIp.toLowerCase().includes(q) ||
          f.dstIp.toLowerCase().includes(q) ||
          String(f.dstPort).includes(q) ||
          f.proto.toLowerCase().includes(q) ||
          f.service.toLowerCase().includes(q)
      )
    : r.flows;
  document.getElementById('net-flows-body').innerHTML =
    list
      .slice(0, 100)
      .map(
        (f) => `<tr>
        <td>${esc(f.srcIp)}</td>
        <td>${esc(f.dstIp)}:${f.dstPort}</td>
        <td><span class="mono-pill">${esc(f.service || f.proto)}</span></td>
        <td>${f.packets.toLocaleString()}</td>
        <td>${fmtBytes(f.origBytes)} / ${fmtBytes(f.respBytes)}</td>
        <td>${f.durationSec}s</td>
      </tr>`
      )
      .join('') || '<tr><td colspan="6">No flows match current filter.</td></tr>';
}

function drawBeaconTimeline() {
  const canvas = document.getElementById('beacon-canvas');
  const r = state.netReport;
  if (!canvas || !r) return;
  const dpr = Math.min(window.devicePixelRatio || 1, 2);
  const w = Math.max(300, canvas.clientWidth || 560);
  const h = 170;
  canvas.width = w * dpr;
  canvas.height = h * dpr;
  const ctx = canvas.getContext('2d');
  ctx.scale(dpr, dpr);

  const isLight = document.documentElement.dataset.theme === 'light';
  const gridCol = isLight ? 'rgba(16,24,40,0.08)' : 'rgba(255,255,255,0.08)';
  const textCol = isLight ? '#475467' : '#9899a8';
  const crimson = isLight ? '#c81e1e' : '#ef4444';
  const cobalt = isLight ? '#1d4ed8' : '#3b82f6';
  const gold = isLight ? '#8a6217' : '#d4af37';

  ctx.clearRect(0, 0, w, h);

  const padL = 44;
  const padR = 14;
  const padT = 18;
  const padB = 26;
  const pw = w - padL - padR;
  const ph = h - padT - padB;

  // Gridlines
  ctx.strokeStyle = gridCol;
  ctx.lineWidth = 1;
  for (let i = 0; i <= 4; i++) {
    const y = padT + (ph / 4) * i;
    ctx.beginPath();
    ctx.moveTo(padL, y);
    ctx.lineTo(w - padR, y);
    ctx.stroke();
  }

  const topB = r.beacons[0];
  if (!topB || !topB.intervals || topB.intervals.length === 0) {
    ctx.fillStyle = textCol;
    ctx.font = '12px "IBM Plex Mono", monospace';
    ctx.fillText('No multi-burst beacon intervals available to plot.', padL + 8, padT + ph / 2);
    return;
  }

  const vals = topB.intervals;
  const maxVal = Math.max(10, Math.ceil(Math.max(...vals) * 1.25));
  const meanY = padT + ph - (topB.meanIntervalSec / maxVal) * ph;

  // Mean reference line
  ctx.save();
  ctx.setLineDash([4, 4]);
  ctx.strokeStyle = gold;
  ctx.lineWidth = 1.2;
  ctx.beginPath();
  ctx.moveTo(padL, meanY);
  ctx.lineTo(w - padR, meanY);
  ctx.stroke();
  ctx.restore();

  // Y labels
  ctx.fillStyle = textCol;
  ctx.font = '10px "IBM Plex Mono", monospace';
  ctx.fillText(`${maxVal}s`, 4, padT + 4);
  ctx.fillText(`${Math.round(maxVal / 2)}s`, 4, padT + ph / 2 + 3);
  ctx.fillText('0s', 14, padT + ph + 3);

  // Stems + dots
  const isHigh = topB.verdict === 'C2_BEACON_HIGH';
  const stroke = isHigh ? crimson : cobalt;
  const step = vals.length > 1 ? pw / (vals.length - 1) : pw / 2;

  ctx.beginPath();
  ctx.strokeStyle = stroke;
  ctx.lineWidth = 1.6;
  vals.forEach((dt, idx) => {
    const x = vals.length > 1 ? padL + idx * step : padL + pw / 2;
    const y = padT + ph - (dt / maxVal) * ph;
    if (idx === 0) ctx.moveTo(x, y);
    else ctx.lineTo(x, y);
  });
  ctx.stroke();

  vals.forEach((dt, idx) => {
    const x = vals.length > 1 ? padL + idx * step : padL + pw / 2;
    const y = padT + ph - (dt / maxVal) * ph;
    ctx.beginPath();
    ctx.fillStyle = stroke;
    ctx.arc(x, y, 3.6, 0, Math.PI * 2);
    ctx.fill();
  });

  // Legend caption
  ctx.fillStyle = textCol;
  ctx.font = '10px "IBM Plex Mono", monospace';
  ctx.fillText(
    `${topB.srcIp} -> ${topB.dstIp}:${topB.dstPort} | μ=${topB.meanIntervalSec}s | jitter ${topB.jitterPct}%`,
    padL,
    h - 7
  );
}

// ---------------------------------------------------------------------------
// TAB 4: MITRE ATT&CK COVERAGE MATRIX
// ---------------------------------------------------------------------------
function renderMatrix() {
  const matrix = buildAttackMatrix({
    sigmaRules: SIGMA_PRESETS,
    yaraRules: YARA_PRESETS,
    binaryReport: state.binaryReport,
    networkReport: state.netReport,
    purpleOutcomes: state.purpleOutcomes,
  });

  document.getElementById('kpi-coverage').textContent = `${matrix.summary.coveragePct}%`;
  document.getElementById('kpi-techs').textContent =
    `${matrix.summary.coveredCount} full · ${matrix.summary.partialCount} partial / ${matrix.summary.totalTechniques}`;

  const grid = document.getElementById('attack-matrix-grid');
  grid.innerHTML = matrix.tactics
    .map(
      (tac) => `
    <div class="tactic-col">
      <div class="tactic-head">
        <div class="tactic-id">${esc(tac.id)}</div>
        <div class="tactic-name">${esc(tac.name)}</div>
      </div>
      ${tac.techniques
        .map(
          (tech) => `
        <button type="button" class="tech-cell ${esc(tech.status)} ${tech.inBinary ? 'binary-hit' : ''} ${tech.inNetwork ? 'net-hit' : ''}" data-tech="${esc(tech.id)}">
          <span class="tech-id">${esc(tech.id)}</span>
          <span class="tech-name">${esc(tech.name)}</span>
          <span class="tech-meta">S:${tech.sigmaRules.length} Y:${tech.yaraRules.length}${tech.outcome ? ` · ${tech.outcome.toUpperCase()}` : ''}${tech.inBinary ? ' · BIN' : ''}${tech.inNetwork ? ' · NET' : ''}</span>
        </button>`
        )
        .join('')}
    </div>`
    )
    .join('');

  renderTechniqueDetail(matrix, state.selectedTechId);
}

function renderTechniqueDetail(matrix, techId) {
  let found = null;
  for (const tac of matrix.tactics) {
    const t = tac.techniques.find((x) => x.id === techId);
    if (t) {
      found = t;
      break;
    }
  }
  if (!found) return;
  document.getElementById('tech-detail-title').textContent = `${found.id} — ${found.name}`;
  document.getElementById('tech-detail-badge').textContent = `${found.tacticName} · ${found.status.toUpperCase()}`;
  document.getElementById('tech-detail-body').innerHTML = [
    ['Sigma Detections', found.sigmaRules.join(', ') || 'None mapped'],
    ['YARA Signatures', found.yaraRules.join(', ') || 'None mapped'],
    ['Observed in Active Binary / PCAP', `${found.inBinary ? 'BINARY HIT' : 'Binary: no'} · ${found.inNetwork ? 'PCAP/ZEEK HIT' : 'Network: no'}`],
    ['Purple-Team Validation', found.outcome ? found.outcome.toUpperCase() : 'Auto (click tile to cycle)'],
  ]
    .map(([k, v]) => `<div class="kv-item"><span class="kv-k">${esc(k)}</span><span class="kv-v">${esc(v)}</span></div>`)
    .join('');
}

// ---------------------------------------------------------------------------
// TAB 4: ZOTHOS LOCAL SANDBOX & OPEN-SOURCE STACK
// ---------------------------------------------------------------------------
function renderStackAndCompose() {
  document.getElementById('stack-count-pill').textContent = `${OPEN_SOURCE_STACK.length} verified repos`;
  document.getElementById('oss-stack-body').innerHTML = OPEN_SOURCE_STACK.map(
    (s) => `<tr>
      <td><a href="${esc(s.url)}" target="_blank" rel="noopener noreferrer" style="color:var(--gold);text-decoration:none;font-weight:600">${esc(s.name)}</a><div class="cap-meta">${esc(s.repo)}</div></td>
      <td><span class="mono-pill">${esc(s.team)}</span></td>
      <td>${esc(s.lang)}</td>
      <td>${esc(s.role)}</td>
    </tr>`
  ).join('');
  document.getElementById('sandbox-compose-box').textContent = generateSandboxCompose(state.composeProfile);
}

async function probeLocalDaemon() {
  const dot = document.getElementById('daemon-dot');
  const lbl = document.getElementById('daemon-label');
  const isLocalOrTailnet =
    ['127.0.0.1', 'localhost'].includes(location.hostname) ||
    location.hostname.endsWith('.ts.net') ||
    location.hostname.startsWith('100.');
  const apiBase = isLocalOrTailnet && location.port === '8162' ? '' : 'http://127.0.0.1:8162';

  try {
    const hRes = await fetch(`${apiBase}/health`, { signal: AbortSignal.timeout(2500) });
    if (!hRes.ok) throw new Error('HTTP ' + hRes.status);
    const health = await hRes.json();
    dot.className = 'dot online';
    lbl.textContent = `Loopback Online · ${health.bind} (${health.uptimeSec}s)`;

    const [inv, tel] = await Promise.all([
      fetch(`${apiBase}/api/sandbox/inventory`).then((r) => r.json()),
      fetch(`${apiBase}/api/sandbox/telemetry`).then((r) => r.json()),
    ]);
    state.hostInventory = inv;
    state.hostTelemetry = tel;
    renderHostPanels(inv, tel);
  } catch {
    dot.className = 'dot offline';
    lbl.textContent = 'Browser-Local Mode (Start zoth-redblue serve for :8162)';
    renderHostOfflineFallback();
  }
}

function renderHostPanels(inv, tel) {
  document.getElementById('host-tools-grid').innerHTML = inv.tools
    .map(
      (t) => `<div class="tool-item">
      <div><strong>${esc(t.name)}</strong><div class="cap-meta">${esc(t.role)}</div></div>
      <span class="mit-tag ${t.installed ? 'on' : 'off'}">${t.installed ? 'READY' : 'INSTALL'}</span>
    </div>`
    )
    .join('');

  document.getElementById('posture-score-pill').textContent = `Posture ${tel.postureScore}/100`;
  document.getElementById('host-telemetry-box').innerHTML = `
    <div class="kv-grid">
      <div class="kv-item"><span class="kv-k">Host / Arch</span><span class="kv-v">${esc(inv.hostname)} (${esc(inv.platform)})</span></div>
      <div class="kv-item"><span class="kv-k">Docker / Sentinel</span><span class="kv-v">Docker: ${inv.dockerServiceActive ? 'ACTIVE' : 'OFF'} · Sentinel: ${inv.zothSentinelActive ? 'ACTIVE' : 'OFF'}</span></div>
      <div class="kv-item"><span class="kv-k">Loopback Sockets</span><span class="kv-v">${tel.loopbackBound} loopback · ${tel.tailnetBound} tailnet · ${tel.wildcardExposed} wildcard</span></div>
      <div class="kv-item"><span class="kv-k">Active Zoth Daemons</span><span class="kv-v">${tel.activeZothDaemons.length} running</span></div>
    </div>
    <div class="imp-lib"><strong>Active Zoth Security &amp; Core Services</strong><div class="cap-meta">${esc(tel.activeZothDaemons.join(' · ') || 'None detected')}</div></div>
  `;
}

function renderHostOfflineFallback() {
  document.getElementById('host-tools-grid').innerHTML =
    '<div class="imp-lib" style="grid-column:1/-1"><strong>Browser-Local Mode Active</strong><div class="cap-meta">Run <code>zoth-redblue serve --port 8162</code> on ZothOS to stream live host binary inventory, Docker daemon status, and loopback socket posture. All PE/ELF dissection, Sigma/YARA evaluation, and ATT&amp;CK exports work 100% offline in your browser right now.</div></div>';
  document.getElementById('posture-score-pill').textContent = 'Browser-Local';
  document.getElementById('host-telemetry-box').innerHTML =
    '<div class="imp-lib"><strong>Zero-Egress Static Mode</strong><div class="cap-meta">No external network requests required. Start the local loopback daemon for live host telemetry.</div></div>';
}

// ---------------------------------------------------------------------------
// EVENT WIRING & BOOT
// ---------------------------------------------------------------------------
function wireEvents() {
  // Tabs
  function activateTab(tab) {
    document.querySelectorAll('.tab-btn').forEach((b) => {
      const active = b.dataset.tab === tab;
      b.classList.toggle('active', active);
      b.setAttribute('aria-selected', active ? 'true' : 'false');
    });
    document.querySelectorAll('.panel').forEach((p) => {
      p.classList.toggle('active', p.id === `panel-${tab}`);
    });
    if (tab === 'network') requestAnimationFrame(drawBeaconTimeline);
  }
  document.querySelectorAll('.tab-btn').forEach((btn) => {
    btn.addEventListener('click', () => activateTab(btn.dataset.tab));
  });
  const initTab = new URLSearchParams(location.search).get('tab');
  if (initTab && ['dissector', 'forge', 'network', 'matrix', 'sandbox'].includes(initTab)) {
    activateTab(initTab);
  }

  // Network specimen & file dropzone
  document.querySelectorAll('[data-net-specimen]').forEach((btn) => {
    btn.addEventListener('click', () => loadNetSpecimen(btn.dataset.netSpecimen));
  });
  const netInput = document.getElementById('net-file-input');
  const netDz = document.getElementById('net-dropzone');
  netInput?.addEventListener('change', (e) => loadCustomNetFile(e.target.files?.[0]));
  netDz?.addEventListener('click', () => netInput?.click());
  netDz?.addEventListener('dragover', (e) => {
    e.preventDefault();
    netDz.classList.add('dragover');
  });
  netDz?.addEventListener('dragleave', () => netDz.classList.remove('dragover'));
  netDz?.addEventListener('drop', (e) => {
    e.preventDefault();
    netDz.classList.remove('dragover');
    loadCustomNetFile(e.dataTransfer?.files?.[0]);
  });
  document.getElementById('net-flow-filter')?.addEventListener('input', renderNetFlowsTable);
  document.querySelectorAll('[data-net-rule]').forEach((btn) => {
    btn.addEventListener('click', () => {
      state.netRuleMode = btn.dataset.netRule;
      document.querySelectorAll('[data-net-rule]').forEach((b) => b.classList.toggle('active', b === btn));
      renderNetRuleBox();
    });
  });
  document.getElementById('btn-copy-net-rule')?.addEventListener('click', () => {
    copyText(document.getElementById('net-rule-box').textContent, `Copied ${state.netRuleMode.toUpperCase()} rule`);
  });
  document.getElementById('btn-send-sigma')?.addEventListener('click', () => {
    if (!state.netReport?.generatedRules?.sigma) return;
    document.getElementById('sigma-editor').value = state.netReport.generatedRules.sigma;
    runSigmaEval();
    activateTab('forge');
    toast('Loaded synthesized Network Sigma rule into Forge');
  });
  document.getElementById('btn-download-net-raw')?.addEventListener('click', () => {
    if (!state.netRawBytes) return;
    downloadFile(state.netRawBytes, state.netFilename, state.netMime);
  });
  document.getElementById('btn-export-net-json')?.addEventListener('click', () => {
    if (state.netReport) {
      downloadFile(JSON.stringify(state.netReport, null, 2), `${state.netReport.filename}.analysis.json`, 'application/json');
    }
  });
  window.addEventListener('resize', () => {
    if (document.getElementById('panel-network')?.classList.contains('active')) drawBeaconTimeline();
  });

  // Specimen buttons
  document.querySelectorAll('[data-specimen]').forEach((btn) => {
    btn.addEventListener('click', () => loadSpecimen(btn.dataset.specimen));
  });

  // File input & drag-drop
  const fileInput = document.getElementById('binary-file-input');
  const dz = document.getElementById('binary-dropzone');
  fileInput.addEventListener('change', (e) => loadCustomFile(e.target.files?.[0]));
  dz.addEventListener('click', () => fileInput.click());
  dz.addEventListener('dragover', (e) => {
    e.preventDefault();
    dz.classList.add('dragover');
  });
  dz.addEventListener('dragleave', () => dz.classList.remove('dragover'));
  dz.addEventListener('drop', (e) => {
    e.preventDefault();
    dz.classList.remove('dragover');
    loadCustomFile(e.dataTransfer?.files?.[0]);
  });

  document.getElementById('string-filter').addEventListener('input', renderStringsTable);
  document.getElementById('analyst-notes').addEventListener('input', (e) => {
    if (!state.binaryReport) return;
    const notesMap = loadJson(NOTES_KEY, {});
    notesMap[state.binaryReport.fingerprint] = e.target.value;
    saveJson(NOTES_KEY, notesMap);
  });

  // Actions
  document.getElementById('btn-copy-sol').addEventListener('click', (e) => {
    e.preventDefault();
    copyText(SOLANA_TIP, 'Copied Solana tip address');
  });
  document.getElementById('btn-copy-hex').addEventListener('click', () => copyText(state.binaryReport?.hexPreview || '', 'Copied hex slice'));
  document.getElementById('btn-export-dissect').addEventListener('click', () => {
    if (state.binaryReport) downloadFile(JSON.stringify(state.binaryReport, null, 2), `${state.binaryReport.filename}.dissect.json`, 'application/json');
  });
  document.getElementById('btn-run-sigma').addEventListener('click', () => {
    runSigmaEval();
    toast('Evaluated Sigma rule');
  });
  document.getElementById('btn-copy-sigma').addEventListener('click', () => copyText(document.getElementById('sigma-editor').value, 'Copied Sigma YAML'));
  document.getElementById('btn-copy-siem').addEventListener('click', () => copyText(document.getElementById('sigma-compiled-box').textContent, `Copied ${state.siemTarget.toUpperCase()} query`));
  document.getElementById('btn-download-siem').addEventListener('click', () => {
    const ext = state.siemTarget === 'wazuh' ? 'xml' : state.siemTarget === 'sql' ? 'sql' : 'txt';
    downloadFile(document.getElementById('sigma-compiled-box').textContent, `zoth-sigma-${state.siemTarget}.${ext}`);
  });
  document.getElementById('btn-run-yara').addEventListener('click', () => {
    runYaraScan();
    toast('YARA scan complete');
  });
  document.getElementById('btn-scan-all-yara').addEventListener('click', () => {
    runFullYaraPack();
    toast('Ran full 6-rule YARA pack');
  });

  // ATT&CK Matrix interactions
  document.getElementById('attack-matrix-grid').addEventListener('click', (e) => {
    const cell = e.target.closest('[data-tech]');
    if (!cell) return;
    const tid = cell.dataset.tech;
    const order = [null, 'detected', 'prevented', 'missed'];
    if (state.selectedTechId === tid) {
      const cur = state.purpleOutcomes[tid] || null;
      const next = order[(order.indexOf(cur) + 1) % order.length];
      if (next) state.purpleOutcomes[tid] = next;
      else delete state.purpleOutcomes[tid];
      saveJson(PURPLE_KEY, state.purpleOutcomes);
    } else {
      state.selectedTechId = tid;
    }
    renderMatrix();
  });
  document.getElementById('btn-export-navigator').addEventListener('click', () => {
    const matrix = buildAttackMatrix({
      sigmaRules: SIGMA_PRESETS,
      yaraRules: YARA_PRESETS,
      binaryReport: state.binaryReport,
      networkReport: state.netReport,
      purpleOutcomes: state.purpleOutcomes,
    });
    const layer = exportNavigatorLayer(matrix);
    downloadFile(JSON.stringify(layer, null, 2), 'zoth-attack-navigator-v4.5.json', 'application/json');
  });
  document.getElementById('btn-reset-purple').addEventListener('click', () => {
    state.purpleOutcomes = {};
    saveJson(PURPLE_KEY, {});
    renderMatrix();
    toast('Reset Purple-Team exercise marks');
  });

  // Sandbox compose & refresh
  document.querySelectorAll('[data-compose]').forEach((btn) => {
    btn.addEventListener('click', () => {
      state.composeProfile = btn.dataset.compose;
      document.querySelectorAll('[data-compose]').forEach((b) => b.classList.toggle('active', b === btn));
      document.getElementById('sandbox-compose-box').textContent = generateSandboxCompose(state.composeProfile);
    });
  });
  document.getElementById('btn-copy-compose').addEventListener('click', () => copyText(document.getElementById('sandbox-compose-box').textContent, 'Copied docker-compose.yml'));
  document.getElementById('btn-download-compose').addEventListener('click', () => downloadFile(document.getElementById('sandbox-compose-box').textContent, 'docker-compose.yml', 'text/yaml'));
  document.getElementById('btn-refresh-host').addEventListener('click', () => {
    probeLocalDaemon();
    toast('Refreshed host sensor probe');
  });

  // Full export
  document.getElementById('btn-export-bundle').addEventListener('click', () => {
    const matrix = buildAttackMatrix({
      sigmaRules: SIGMA_PRESETS,
      yaraRules: YARA_PRESETS,
      binaryReport: state.binaryReport,
      networkReport: state.netReport,
      purpleOutcomes: state.purpleOutcomes,
    });
    const bundle = {
      generatedAt: new Date().toISOString(),
      tool: 'zoth-redblue-arena v1.1.0',
      binaryDissection: state.binaryReport,
      networkAnalysis: state.netReport,
      sigmaEvaluation: state.sigmaResult,
      yaraScan: state.yaraResult,
      attackCoverage: matrix.summary,
      navigatorLayer: exportNavigatorLayer(matrix),
    };
    downloadFile(JSON.stringify(bundle, null, 2), 'zoth-redblue-full-report.json', 'application/json');
  });
}

// Boot directly into active multi-pane workstation
initTheme();
initSeamCanvas();
initForgeUI();
wireEvents();
loadSpecimen('pe64-packed-beacon');
loadNetSpecimen('pcap-c2-beacon');
runSigmaEval();
renderStackAndCompose();
probeLocalDaemon();
