/**
 * Local ZothOS Host Probe (Read-Only)
 * Inspects installed analysis/defensive binaries, Docker daemon status,
 * loopback listening ports, and Zoth security services.
 */

import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import { OPEN_SOURCE_STACK } from '../public/lib/presets.js';

function whichCmd(cmd) {
  try {
    const out = execFileSync('which', [cmd], { encoding: 'utf8', timeout: 2000, stdio: ['ignore', 'pipe', 'ignore'] }).trim();
    return out || null;
  } catch {
    return null;
  }
}

function safeExec(cmd, args = [], timeout = 3000) {
  try {
    return execFileSync(cmd, args, { encoding: 'utf8', timeout, stdio: ['ignore', 'pipe', 'ignore'] }).trim();
  } catch {
    return '';
  }
}

export function probeHostInventory() {
  const tools = [
    { name: 'docker', role: 'Container Sandbox Runtime', team: 'Infra' },
    { name: 'nuclei', role: 'YAML Vulnerability Engine', team: 'Red' },
    { name: 'readelf', role: 'ELF Header & Symbol Inspector', team: 'RE' },
    { name: 'objdump', role: 'Binary Disassembler', team: 'RE' },
    { name: 'strings', role: 'Printable Indicator Extractor', team: 'RE' },
    { name: 'file', role: 'Magic Byte Classifier', team: 'RE' },
    { name: 'ss', role: 'Live Socket Telemetry', team: 'Blue' },
    { name: 'yara', role: 'YARA Signature Engine', team: 'Blue' },
    { name: 'yr', role: 'YARA-X Rust Engine', team: 'Blue' },
    { name: 'capa', role: 'Mandiant Capability Extractor', team: 'Blue' },
    { name: 'falco', role: 'eBPF Runtime Intrusion Sensor', team: 'Blue' },
    { name: 'sliver', role: 'Adversary Emulation C2', team: 'Red' },
  ].map((t) => {
    const resolved = whichCmd(t.name);
    return { ...t, installed: Boolean(resolved), path: resolved || null };
  });

  const installedCount = tools.filter((t) => t.installed).length;
  const dockerRunning = safeExec('systemctl', ['is-active', 'docker']) === 'active';
  const zothSentinel = safeExec('systemctl', ['is-active', 'zoth-sentinel']) === 'active';

  const stack = OPEN_SOURCE_STACK.map((item) => ({
    ...item,
    hostReady: Boolean(whichCmd(item.checkBin)),
  }));

  return {
    timestamp: new Date().toISOString(),
    hostname: os.hostname(),
    platform: `${os.platform()} ${os.arch()}`,
    dockerServiceActive: dockerRunning,
    zothSentinelActive: zothSentinel,
    installedToolCount: installedCount,
    totalProbedTools: tools.length,
    tools,
    openSourceStack: stack,
  };
}

export function probeLoopbackTelemetry() {
  const ssOut = safeExec('ss', ['-tlnH']);
  const sockets = [];
  for (const line of ssOut.split('\n')) {
    const parts = line.trim().split(/\s+/);
    if (parts.length < 4) continue;
    const local = parts[3];
    const isLoopback = local.startsWith('127.') || local.startsWith('[::1]') || local.startsWith('::1');
    const portMatch = local.match(/:(\d+)$/);
    const port = portMatch ? Number(portMatch[1]) : null;
    if (port) {
      sockets.push({
        address: local,
        port,
        scope: isLoopback ? 'loopback' : local.startsWith('100.') ? 'tailnet' : 'all-interfaces',
      });
    }
  }

  const userServicesRaw = safeExec('systemctl', ['--user', 'list-units', '--type=service', '--state=running', '--no-legend', '--no-pager']);
  const securityDaemons = userServicesRaw
    .split('\n')
    .map((l) => l.trim().split(/\s+/)[0])
    .filter((n) => n && /zoth|guard|vault|sentinel|chronicle|bridge|studio|redblue/i.test(n));

  const loopbackOnlyCount = sockets.filter((s) => s.scope === 'loopback').length;
  const exposedCount = sockets.filter((s) => s.scope === 'all-interfaces').length;
  const postureScore = Math.max(40, Math.min(100, 100 - exposedCount * 10));

  return {
    timestamp: new Date().toISOString(),
    totalListeningSockets: sockets.length,
    loopbackBound: loopbackOnlyCount,
    tailnetBound: sockets.filter((s) => s.scope === 'tailnet').length,
    wildcardExposed: exposedCount,
    postureScore,
    sockets: sockets.slice(0, 40),
    activeZothDaemons: securityDaemons.slice(0, 25),
    hasLocalSandboxDir: fs.existsSync('/home/zoth/NullAITech/zoth-redblue-arena'),
  };
}
