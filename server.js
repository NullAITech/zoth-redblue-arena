#!/usr/bin/env node
/**
 * Zoth Red/Blue Team Wing — Loopback HTTP Server & REST API (127.0.0.1:8162)
 * Serves the standalone browser-local workstation from ./public and exposes
 * read-only local host inventory, binary dissection, Sigma/YARA evaluation,
 * MITRE ATT&CK matrix, and isolated lab docker-compose generation.
 */

import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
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
} from './public/lib/engine.js';
import { SIGMA_PRESETS, YARA_PRESETS, TELEMETRY_PACKS } from './public/lib/presets.js';
import { probeHostInventory, probeLoopbackTelemetry } from './src/hostProbe.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PUBLIC_DIR = path.join(__dirname, 'public');
const PORT = Number(process.env.PORT || 8162);
const HOST = process.env.HOST || '127.0.0.1';
const STARTED_AT = Date.now();

const MIME = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.mjs': 'application/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.jpg': 'image/jpeg',
  '.txt': 'text/plain; charset=utf-8',
  '.xml': 'application/xml; charset=utf-8',
};

function sendJson(res, status, data) {
  const body = JSON.stringify(data, null, 2);
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Access-Control-Allow-Origin': '*',
    'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
    'Access-Control-Allow-Headers': 'Content-Type',
    'X-Content-Type-Options': 'nosniff',
  });
  res.end(body);
}

function readJsonBody(req, maxBytes = 8 * 1024 * 1024) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let size = 0;
    req.on('data', (c) => {
      size += c.length;
      if (size > maxBytes) {
        reject(new Error('Payload too large'));
        req.destroy();
        return;
      }
      chunks.push(c);
    });
    req.on('end', () => {
      try {
        const raw = Buffer.concat(chunks).toString('utf8');
        resolve(raw ? JSON.parse(raw) : {});
      } catch (err) {
        reject(err);
      }
    });
    req.on('error', reject);
  });
}

function serveStatic(reqPath, res) {
  const clean = reqPath.split('?')[0];
  let rel = clean === '/' ? '/index.html' : clean;
  const candidate = path.resolve(PUBLIC_DIR, '.' + rel);
  if (!candidate.startsWith(PUBLIC_DIR)) {
    res.writeHead(403);
    res.end('Forbidden');
    return;
  }
  const target = fs.existsSync(candidate) && fs.statSync(candidate).isFile()
    ? candidate
    : path.join(PUBLIC_DIR, 'index.html');
  const ext = path.extname(target).toLowerCase();
  res.writeHead(200, {
    'Content-Type': MIME[ext] || 'application/octet-stream',
    'Content-Security-Policy': "frame-ancestors 'self' http://127.0.0.1:3000 http://localhost:3000 http://127.0.0.1:5173 http://localhost:5173 https://*.ts.net:*",
    'X-Content-Type-Options': 'nosniff',
    'Referrer-Policy': 'strict-origin-when-cross-origin',
    'Cache-Control': 'no-cache',
  });
  fs.createReadStream(target).pipe(res);
}

export function createServer() {
  return http.createServer(async (req, res) => {
    const urlObj = new URL(req.url || '/', `http://${HOST}:${PORT}`);
    const pathname = urlObj.pathname;

    if (req.method === 'OPTIONS') {
      res.writeHead(204, {
        'Access-Control-Allow-Origin': '*',
        'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
        'Access-Control-Allow-Headers': 'Content-Type',
      });
      res.end();
      return;
    }

    try {
      if (pathname === '/health' && req.method === 'GET') {
        return sendJson(res, 200, {
          status: 'ok',
          service: 'zoth-redblue-arena',
          version: '1.1.0',
          bind: `${HOST}:${PORT}`,
          uptimeSec: Math.round((Date.now() - STARTED_AT) / 1000),
          loopbackOnly: HOST === '127.0.0.1' || HOST === 'localhost',
          modules: ['binary-dissector', 'sigma-yara-forge', 'pcap-zeek-analyzer', 'attack-matrix', 'sandbox-probe'],
        });
      }

      if (pathname === '/api/sandbox/inventory' && req.method === 'GET') {
        return sendJson(res, 200, probeHostInventory());
      }

      if (pathname === '/api/sandbox/telemetry' && req.method === 'GET') {
        return sendJson(res, 200, probeLoopbackTelemetry());
      }

      if (pathname === '/api/sandbox/compose' && req.method === 'GET') {
        const profile = urlObj.searchParams.get('profile') || 'purple-loopback-lab';
        return sendJson(res, 200, {
          profile,
          yaml: generateSandboxCompose(profile),
        });
      }

      if (pathname === '/api/matrix' && req.method === 'GET') {
        const spec = createSpecimen('pe64-packed-beacon');
        const report = dissectBinary(spec.bytes, spec.filename);
        const matrix = buildAttackMatrix({ binaryReport: report });
        return sendJson(res, 200, {
          matrix,
          navigatorLayer: exportNavigatorLayer(matrix),
        });
      }

      if (pathname === '/api/dissect' && req.method === 'POST') {
        const body = await readJsonBody(req);
        let bytes;
        let filename = body.filename || 'uploaded.bin';
        if (body.specimenId) {
          const spec = createSpecimen(body.specimenId);
          bytes = spec.bytes;
          filename = spec.filename;
        } else if (body.base64) {
          bytes = new Uint8Array(Buffer.from(body.base64, 'base64'));
        } else if (body.localPath && typeof body.localPath === 'string') {
          const resolved = path.resolve(body.localPath);
          if (!fs.existsSync(resolved) || !fs.statSync(resolved).isFile()) {
            return sendJson(res, 404, { error: `File not found: ${resolved}` });
          }
          const st = fs.statSync(resolved);
          if (st.size > 16 * 1024 * 1024) {
            return sendJson(res, 413, { error: 'File exceeds 16 MB local static analysis limit' });
          }
          bytes = new Uint8Array(fs.readFileSync(resolved));
          filename = path.basename(resolved);
        } else {
          return sendJson(res, 400, { error: 'Provide specimenId, base64, or localPath' });
        }
        return sendJson(res, 200, dissectBinary(bytes, filename));
      }

      if (pathname === '/api/sigma/eval' && req.method === 'POST') {
        const body = await readJsonBody(req);
        const yaml = body.yaml || SIGMA_PRESETS[0].yaml;
        const events = Array.isArray(body.events) ? body.events : TELEMETRY_PACKS[0].events;
        return sendJson(res, 200, evaluateSigma(yaml, events));
      }

      if (pathname === '/api/sigma/transpile' && req.method === 'POST') {
        const body = await readJsonBody(req);
        const yaml = body.yaml || SIGMA_PRESETS[0].yaml;
        const target = body.target || 'splunk';
        return sendJson(res, 200, {
          target,
          query: transpileSigma(yaml, target),
        });
      }

      if (pathname === '/api/yara/scan' && req.method === 'POST') {
        const body = await readJsonBody(req);
        const rule = body.rule || YARA_PRESETS[0].rule;
        let data;
        if (body.specimenId) {
          data = createSpecimen(body.specimenId).bytes;
        } else if (body.base64) {
          data = new Uint8Array(Buffer.from(body.base64, 'base64'));
        } else {
          data = body.text || '';
        }
        return sendJson(res, 200, scanYara(rule, data));
      }

      if (pathname === '/api/net/specimen' && req.method === 'GET') {
        const id = urlObj.searchParams.get('id') || 'pcap-c2-beacon';
        const spec = createNetSpecimen(id);
        res.writeHead(200, {
          'Content-Type': spec.mime,
          'Content-Disposition': `attachment; filename="${spec.filename}"`,
          'Access-Control-Allow-Origin': '*',
          'X-Content-Type-Options': 'nosniff',
        });
        res.end(Buffer.from(spec.bytes));
        return;
      }

      if (pathname === '/api/net/analyze' && req.method === 'POST') {
        const body = await readJsonBody(req, 24 * 1024 * 1024);
        let input;
        let filename = body.filename || 'capture.pcap';
        if (body.specimenId) {
          const spec = createNetSpecimen(body.specimenId);
          input = spec.bytes;
          filename = spec.filename;
        } else if (body.base64) {
          input = new Uint8Array(Buffer.from(body.base64, 'base64'));
        } else if (typeof body.text === 'string') {
          input = body.text;
          filename = body.filename || 'zeek.log';
        } else if (body.localPath && typeof body.localPath === 'string') {
          const resolved = path.resolve(body.localPath);
          if (!fs.existsSync(resolved) || !fs.statSync(resolved).isFile()) {
            return sendJson(res, 404, { error: `File not found: ${resolved}` });
          }
          const st = fs.statSync(resolved);
          if (st.size > 24 * 1024 * 1024) {
            return sendJson(res, 413, { error: 'Capture exceeds 24 MB local analysis limit' });
          }
          input = new Uint8Array(fs.readFileSync(resolved));
          filename = path.basename(resolved);
        } else {
          return sendJson(res, 400, { error: 'Provide specimenId, base64, text, or localPath' });
        }
        return sendJson(res, 200, analyzeNetworkCapture(input, filename));
      }

      if (pathname.startsWith('/api/')) {
        return sendJson(res, 404, { error: `Unknown endpoint: ${pathname}` });
      }

      return serveStatic(pathname, res);
    } catch (err) {
      return sendJson(res, 500, { error: err.message || 'Internal error' });
    }
  });
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const srv = createServer();
  srv.listen(PORT, HOST, () => {
    console.log(`[zoth-redblue-arena] Listening on http://${HOST}:${PORT} (loopback-only)`);
  });
}
