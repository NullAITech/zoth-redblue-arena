import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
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
} from '../public/lib/engine.js';
import { SIGMA_PRESETS, YARA_PRESETS, TELEMETRY_PACKS } from '../public/lib/presets.js';
import { createServer } from '../server.js';

test('dissectBinary parses synthetic PE64 specimen with imports, UPX1 entropy, and ATT&CK capabilities', () => {
  const spec = createSpecimen('pe64-packed-beacon');
  const rep = dissectBinary(spec.bytes, spec.filename);
  assert.equal(rep.format, 'PE32+ (64-bit Windows)');
  assert.equal(rep.architecture, 'x86_64 (AMD64)');
  assert.equal(rep.sections.length, 4);
  const upx = rep.sections.find((s) => s.name === 'UPX1');
  assert.ok(upx && upx.rwx && upx.entropy > 7.0);
  assert.equal(rep.imports.length, 2);
  assert.ok(rep.mitreTechniques.includes('T1055'));
  assert.ok(rep.mitreTechniques.includes('T1562.001'));
  assert.ok(rep.riskScore >= 60);
});

test('dissectBinary parses real Linux /bin/ls ELF64 binary accurately', () => {
  const target = fs.existsSync('/bin/ls') ? '/bin/ls' : '/usr/bin/env';
  const bytes = new Uint8Array(fs.readFileSync(target));
  const rep = dissectBinary(bytes, 'ls');
  assert.ok(rep.format.startsWith('ELF64'));
  assert.ok(rep.sections.length > 5);
  assert.ok(rep.overallEntropy > 1.0 && rep.overallEntropy < 8.0);
  assert.equal(rep.mitigations.NX_Stack, true);
});

test('Sigma evaluator executes rules with filters and zero false positives on VS Code benign event', () => {
  const psRule = SIGMA_PRESETS.find((r) => r.id === 'sigma-powershell-encoded');
  const res = evaluateSigma(psRule.yaml, TELEMETRY_PACKS[0].events);
  assert.equal(res.rule.errors.length, 0);
  assert.equal(res.matchCount, 1);
  assert.equal(res.metrics.truePositives, 1);
  assert.equal(res.metrics.falsePositives, 0);

  // Also verify wildcard quantifier "1 of selection_*" matches bash reverse shell
  const revRule = SIGMA_PRESETS.find((r) => r.id === 'sigma-linux-revshell');
  const revRes = evaluateSigma(revRule.yaml, TELEMETRY_PACKS[0].events);
  assert.equal(revRes.matchCount, 1);
  assert.equal(revRes.metrics.truePositives, 1);
});

test('Sigma transpiler outputs valid Splunk, Elastic, Wazuh, and SQL queries', () => {
  const rule = SIGMA_PRESETS[0].yaml;
  assert.match(transpileSigma(rule, 'splunk'), /index=sysmon/);
  assert.match(transpileSigma(rule, 'elastic'), /Elastic KQL/);
  assert.match(transpileSigma(rule, 'wazuh'), /<rule id="100800"/);
  assert.match(transpileSigma(rule, 'sql'), /SELECT timestamp/);
});

test('YARA scanner matches hex wildcard syscall stub and ascii strings in PE64 specimen', () => {
  const spec = createSpecimen('pe64-packed-beacon');
  const rule = YARA_PRESETS.find((r) => r.id === 'yara-pe-syscall-evasion').rule;
  const res = scanYara(rule, spec.bytes);
  assert.equal(res.matched, true);
  assert.ok(res.matches.some((m) => m.id === '$syscall_stub' && m.offsets.includes('0x400')));
});

test('ATT&CK matrix builds 30 techniques and exports Navigator v4.5 JSON', () => {
  const spec = createSpecimen('pe64-packed-beacon');
  const rep = dissectBinary(spec.bytes, spec.filename);
  const matrix = buildAttackMatrix({ binaryReport: rep });
  assert.equal(matrix.summary.totalTechniques, 30);
  assert.ok(matrix.summary.coveragePct >= 40);
  const nav = exportNavigatorLayer(matrix);
  assert.equal(nav.versions.layer, '4.5');
  assert.equal(nav.techniques.length, 30);
});

test('Loopback HTTP server exposes /health and /api/* endpoints', async () => {
  const srv = createServer();
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  const port = srv.address().port;
  try {
    const h = await fetch(`http://127.0.0.1:${port}/health`).then((r) => r.json());
    assert.equal(h.status, 'ok');
    const inv = await fetch(`http://127.0.0.1:${port}/api/sandbox/inventory`).then((r) => r.json());
    assert.ok(inv.totalProbedTools >= 10);
    const comp = await fetch(`http://127.0.0.1:${port}/api/sandbox/compose?profile=deception-canary`).then((r) => r.json());
    assert.match(comp.yaml, /opencanary/);
  } finally {
    srv.close();
  }
});

test('Sandbox compose always binds strictly to 127.0.0.1 and internal sandbox-net', () => {
  const yaml = generateSandboxCompose('purple-loopback-lab');
  assert.match(yaml, /internal: true/);
  assert.match(yaml, /127\.0\.0\.1:/);
});

test('analyzeNetworkCapture parses binary PCAP specimen with RITA beacon, MD5 JA3, DNS tunnel & HTTP probe', () => {
  const spec = createNetSpecimen('pcap-c2-beacon');
  // Verify valid libpcap LE magic bytes
  assert.equal(spec.bytes[0], 0xd4);
  assert.equal(spec.bytes[1], 0xc3);
  assert.equal(spec.bytes[2], 0xb2);
  assert.equal(spec.bytes[3], 0xa1);

  const rep = analyzeNetworkCapture(spec.bytes, spec.filename);
  assert.match(rep.format, /^PCAP v2\.4/);
  assert.ok(rep.summary.packets >= 30);
  assert.ok(rep.summary.beaconsHigh >= 1);
  assert.equal(rep.beacons[0].dstIp, '198.51.100.77');
  assert.ok(rep.beacons[0].score >= 0.78);
  assert.ok(Math.abs(rep.beacons[0].meanIntervalSec - 60) < 5);

  // Verify DNS tunneling entropy detection
  const exfilDns = rep.dnsProfiles.find((d) => d.baseDomain === 'lab.invalid');
  assert.ok(exfilDns && exfilDns.verdict === 'DNS_TUNNEL_SUSPECT');
  assert.ok(exfilDns.avgSubEntropy >= 3.5);

  // Verify TLS ClientHello SNI & 32-hex MD5 JA3
  const c2Tls = rep.tlsFingerprints.find((t) => t.sni === 'cdn-telemetry.lab.invalid');
  assert.ok(c2Tls && /^[0-9a-f]{32}$/.test(c2Tls.ja3Hash));
  assert.equal(c2Tls.severity, 'high');

  // Verify curl HTTP detection & synthesized Sigma/Suricata rules
  assert.ok(rep.httpRequests.some((h) => h.suspicious && /curl/.test(h.userAgent)));
  assert.match(rep.generatedRules.sigma, /DestinationIp: '198\.51\.100\.77'/);
  assert.match(rep.generatedRules.suricata, /alert tcp \$HOME_NET/);
  assert.ok(rep.mitreTechniques.includes('T1071.001'));
  assert.ok(rep.mitreTechniques.includes('T1071.004'));
});

test('analyzeNetworkCapture parses Zeek TSV conn.log with beacon, DNS tunnel, exfil asymmetry & port sweep', () => {
  const spec = createNetSpecimen('zeek-dns-tunnel');
  const rep = analyzeNetworkCapture(spec.bytes, spec.filename);
  assert.match(rep.format, /^Zeek TSV/);
  assert.ok(rep.summary.beaconsHigh >= 1);
  assert.ok(rep.summary.dnsTunnels >= 1);
  assert.ok(rep.findings.some((f) => f.category === 'Exfiltration Asymmetry'));
  assert.ok(rep.findings.some((f) => f.category === 'Network Discovery / Sweep'));
  assert.ok(rep.mitreTechniques.includes('T1041'));
  assert.ok(rep.mitreTechniques.includes('T1046'));
});

test('analyzeNetworkCapture parses Zeek NDJSON and rejects false positives on benign PCAP baseline', () => {
  const benign = createNetSpecimen('pcap-benign-baseline');
  const bRep = analyzeNetworkCapture(benign.bytes, benign.filename);
  assert.equal(bRep.summary.beaconsHigh, 0);
  assert.equal(bRep.summary.dnsTunnels, 0);
  assert.equal(bRep.summary.verdict, 'CLEAN_BASELINE');

  // Also test NDJSON Zeek input
  const ndjson = [
    JSON.stringify({ ts: 1765728000, 'id.orig_h': '10.0.0.5', 'id.orig_p': 50001, 'id.resp_h': '198.51.100.9', 'id.resp_p': 443, proto: 'tcp', orig_bytes: 512, resp_bytes: 1024 }),
    JSON.stringify({ ts: 1765728030, 'id.orig_h': '10.0.0.5', 'id.orig_p': 50002, 'id.resp_h': '198.51.100.9', 'id.resp_p': 443, proto: 'tcp', orig_bytes: 516, resp_bytes: 1020 }),
    JSON.stringify({ ts: 1765728060, 'id.orig_h': '10.0.0.5', 'id.orig_p': 50003, 'id.resp_h': '198.51.100.9', 'id.resp_p': 443, proto: 'tcp', orig_bytes: 510, resp_bytes: 1028 }),
    JSON.stringify({ ts: 1765728090, 'id.orig_h': '10.0.0.5', 'id.orig_p': 50004, 'id.resp_h': '198.51.100.9', 'id.resp_p': 443, proto: 'tcp', orig_bytes: 514, resp_bytes: 1024 }),
    JSON.stringify({ ts: 1765728120, 'id.orig_h': '10.0.0.5', 'id.orig_p': 50005, 'id.resp_h': '198.51.100.9', 'id.resp_p': 443, proto: 'tcp', orig_bytes: 512, resp_bytes: 1026 }),
  ].join('\n');
  const zRep = analyzeNetworkCapture(ndjson, 'stream.jsonl');
  assert.equal(zRep.format, 'Zeek JSON / NDJSON Flow Log');
  assert.equal(zRep.summary.beaconsHigh, 1);
  assert.ok(zRep.beacons[0].score >= 0.85);
});

test('analyzeNetworkCapture parses binary PCAPNG (SHB + IDB + EPB) and feeds ATT&CK matrix network hits', () => {
  // Build minimal valid PCAPNG wrapping packets from pcap-c2-beacon
  const pcapSpec = createNetSpecimen('pcap-c2-beacon');
  const dvIn = new DataView(pcapSpec.bytes.buffer, pcapSpec.bytes.byteOffset, pcapSpec.bytes.byteLength);
  const blocks = [];
  // Section Header Block (SHB, 28 bytes)
  const shb = new Uint8Array(28);
  const sdv = new DataView(shb.buffer);
  sdv.setUint32(0, 0x0a0d0d0a, true);
  sdv.setUint32(4, 28, true);
  sdv.setUint32(8, 0x1a2b3c4d, true);
  sdv.setUint16(12, 1, true);
  sdv.setUint32(24, 28, true);
  blocks.push(shb);
  // Interface Description Block (IDB, 20 bytes, Ethernet=1)
  const idb = new Uint8Array(20);
  const idv = new DataView(idb.buffer);
  idv.setUint32(0, 0x00000001, true);
  idv.setUint32(4, 20, true);
  idv.setUint16(8, 1, true);
  idv.setUint32(12, 65535, true);
  idv.setUint32(16, 20, true);
  blocks.push(idb);
  // Convert PCAP packets to EPBs
  let off = 24;
  while (off + 16 <= pcapSpec.bytes.length) {
    const sec = dvIn.getUint32(off, true);
    const usec = dvIn.getUint32(off + 4, true);
    const len = dvIn.getUint32(off + 8, true);
    const pkt = pcapSpec.bytes.subarray(off + 16, off + 16 + len);
    off += 16 + len;
    const padded = (len + 3) & ~3;
    const blen = 32 + padded;
    const epb = new Uint8Array(blen);
    const edv = new DataView(epb.buffer);
    const totalUs = sec * 1e6 + usec;
    edv.setUint32(0, 0x00000006, true);
    edv.setUint32(4, blen, true);
    edv.setUint32(8, 0, true);
    edv.setUint32(12, Math.floor(totalUs / 4294967296), true);
    edv.setUint32(16, totalUs >>> 0, true);
    edv.setUint32(20, len, true);
    edv.setUint32(24, len, true);
    epb.set(pkt, 28);
    edv.setUint32(blen - 4, blen, true);
    blocks.push(epb);
  }
  const totalLen = blocks.reduce((s, b) => s + b.length, 0);
  const pcapng = new Uint8Array(totalLen);
  let p = 0;
  for (const b of blocks) {
    pcapng.set(b, p);
    p += b.length;
  }

  const rep = analyzeNetworkCapture(pcapng, 'converted.pcapng');
  assert.match(rep.format, /^PCAPNG/);
  assert.ok(rep.summary.beaconsHigh >= 1);

  const matrix = buildAttackMatrix({ networkReport: rep });
  assert.ok(matrix.summary.networkHitCount >= 1);
});

test('Loopback HTTP server exposes POST /api/net/analyze and GET /api/net/specimen', async () => {
  const srv = createServer();
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  const port = srv.address().port;
  try {
    const res = await fetch(`http://127.0.0.1:${port}/api/net/analyze`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ specimenId: 'pcap-c2-beacon' }),
    }).then((r) => r.json());
    assert.ok(res.summary.beaconsHigh >= 1);

    const rawRes = await fetch(`http://127.0.0.1:${port}/api/net/specimen?id=pcap-c2-beacon`);
    assert.equal(rawRes.status, 200);
    const buf = new Uint8Array(await rawRes.arrayBuffer());
    assert.equal(buf[0], 0xd4);
  } finally {
    srv.close();
  }
});
