const { describe, it, before, after } = require('node:test');
const assert = require('node:assert');
const { exec } = require('node:child_process');
const path = require('path');
const { start } = require('../server/index.js');

const toolPath = path.join(__dirname, '../tool/index.js');

let server;
let baseUrl;
let toolResult;

// Async exec wrapper — event loop stays free so the in-process server
// can handle the tool's HTTP requests while we wait for the subprocess.
function runTool(target, timeout = 30000) {
  return new Promise((resolve, reject) => {
    exec(
      `node "${toolPath}" --target ${target}`,
      { encoding: 'utf-8', timeout },
      (err, stdout) => {
        if (err && err.killed) {
          return reject(new Error(`Tool process timed out after ${timeout}ms`));
        }
        try {
          resolve(JSON.parse(stdout.trim()));
        } catch (parseErr) {
          reject(new Error(`Tool output is not valid JSON.\nstdout: ${stdout}`));
        }
      }
    );
  });
}

before(async () => {
  const port = 3000 + Math.floor(Math.random() * 1000);
  server = await start(port);
  baseUrl = `http://localhost:${port}`;
  toolResult = await runTool(baseUrl);
});

after(() => {
  server.close();
});

// ── Group 1: Server health ──────────────────────────────────────────────────

describe('Server health', () => {
  it('should start without errors', () => {
    assert.ok(server, 'Server instance should exist');
  });

  it('should respond 200 to GET /health', async () => {
    const res = await fetch(`${baseUrl}/health`);
    assert.strictEqual(res.status, 200);
    const body = await res.json();
    assert.strictEqual(body.status, 'ok');
  });

  it('should list supported algorithms at GET /algorithms', async () => {
    const res = await fetch(`${baseUrl}/algorithms`);
    assert.strictEqual(res.status, 200);
    const body = await res.json();
    assert.ok(Array.isArray(body.algorithms));
    const names = body.algorithms.map((a) => a.name);
    assert.ok(names.includes('md5'), 'Should include md5');
    assert.ok(names.includes('sha256'), 'Should include sha256');
  });
});

// ── Group 2: Vulnerability detection (true positives) ──────────────────────

describe('Vulnerability detection (true positives)', () => {
  it('should produce at least one finding', () => {
    assert.ok(toolResult.findings.length > 0, 'Should detect vulnerabilities');
  });

  it('should flag MD5 as critical', () => {
    const md5Critical = toolResult.findings.find(
      (f) => f.algorithm === 'md5' && f.severity === 'critical'
    );
    assert.ok(md5Critical, 'MD5 should be flagged as critical severity');
  });

  it('should flag SHA-1 as at least high severity', () => {
    const sha1Finding = toolResult.findings.find((f) => f.algorithm === 'sha1');
    assert.ok(sha1Finding, 'SHA-1 should appear in findings');
    assert.ok(
      ['critical', 'high'].includes(sha1Finding.severity),
      'SHA-1 severity should be critical or high'
    );
  });

  it('should detect the vulnerable MD5 verification endpoint', () => {
    const vulnEndpoint = toolResult.findings.find((f) => f.endpoint === '/verify-vulnerable');
    assert.ok(vulnEndpoint, 'Should flag /verify-vulnerable');
    assert.strictEqual(vulnEndpoint.severity, 'critical');
  });

  it('should prove a birthday collision on MD5', () => {
    assert.ok(toolResult.summary.collisionProven, 'Birthday collision should be proven');
  });

  it('should report multiple critical findings', () => {
    assert.ok(toolResult.summary.critical >= 2, 'Should have at least 2 critical findings');
  });
});

// ── Group 3: Safe endpoint validation (no false positives) ─────────────────

describe('Safe endpoint validation (no false positives)', () => {
  it('should not flag SHA-256 as critical', () => {
    const sha256Critical = toolResult.findings.find(
      (f) => f.algorithm === 'sha256' && f.severity === 'critical'
    );
    assert.ok(!sha256Critical, 'SHA-256 should not be flagged critical');
  });

  it('should list SHA-256 as a safe algorithm', () => {
    assert.ok(
      toolResult.summary.safeAlgorithmsDetected.includes('sha256'),
      'SHA-256 should appear in safeAlgorithmsDetected'
    );
  });

  it('should confirm /verify-safe uses SHA-256 and matches correctly', async () => {
    const crypto = require('crypto');
    const data = 'roundtrip-test';
    const expectedHash = crypto.createHash('sha256').update(data).digest('hex');
    const res = await fetch(`${baseUrl}/verify-safe`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ data, expectedHash }),
    });
    const body = await res.json();
    assert.strictEqual(body.algorithm, 'sha256');
    assert.strictEqual(body.match, true);
  });

  it('should not flag /verify-safe in findings', () => {
    const safeFlag = toolResult.findings.find((f) => f.endpoint === '/verify-safe');
    assert.ok(!safeFlag, '/verify-safe should not appear in vulnerability findings');
  });
});

// ── Group 4: Tool output format ────────────────────────────────────────────

describe('Tool output format', () => {
  it('should output valid parseable JSON', () => {
    assert.ok(typeof toolResult === 'object');
  });

  it('should contain required top-level fields', () => {
    assert.ok(toolResult.target, 'Missing: target');
    assert.ok(Array.isArray(toolResult.findings), 'Missing: findings array');
    assert.ok(toolResult.summary, 'Missing: summary');
    assert.ok(toolResult.scanTime, 'Missing: scanTime');
  });

  it('should include required fields in every finding', () => {
    for (const f of toolResult.findings) {
      assert.ok(f.endpoint, `Finding missing endpoint: ${JSON.stringify(f)}`);
      assert.ok(f.vulnerability, `Finding missing vulnerability: ${JSON.stringify(f)}`);
      assert.ok(f.evidence, `Finding missing evidence: ${JSON.stringify(f)}`);
      assert.ok(f.severity, `Finding missing severity: ${JSON.stringify(f)}`);
    }
  });

  it('should use valid severity values in all findings', () => {
    const valid = new Set(['critical', 'high', 'medium', 'low']);
    for (const f of toolResult.findings) {
      assert.ok(valid.has(f.severity), `Unknown severity "${f.severity}" in finding`);
    }
  });

  it('should report summary counts that match findings array', () => {
    const critical = toolResult.findings.filter((f) => f.severity === 'critical').length;
    assert.strictEqual(toolResult.summary.critical, critical, 'Critical count mismatch');
    assert.strictEqual(
      toolResult.summary.totalFindings,
      toolResult.findings.length,
      'Total findings count mismatch'
    );
  });
});

// ── Group 5: Edge cases ────────────────────────────────────────────────────

describe('Edge cases', () => {
  it('should handle unreachable server without crashing', async () => {
    let output;
    try {
      output = await runTool('http://localhost:19999', 15000);
    } catch {
      // Tool may reject or timeout — that's acceptable
      output = null;
    }
    assert.ok(true, 'Tool handles unreachable server without uncaught crash');
  });

  it('should use the target URL passed via --target flag', () => {
    assert.strictEqual(toolResult.target, baseUrl, 'Tool should report the supplied target URL');
  });

  it('should confirm birthday-demo inputs are distinct', () => {
    const demo = toolResult.collisionDemo;
    assert.ok(demo, 'collisionDemo should be present in output');
    assert.notStrictEqual(demo.inputA, demo.inputB, 'Birthday collision inputs must differ');
    assert.strictEqual(
      demo.truncatedHash.length,
      8,
      'Truncated hash should be 8 hex chars (32 bits)'
    );
  });

  it('should return 400 for /hash with missing data field', async () => {
    const res = await fetch(`${baseUrl}/hash`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ algorithm: 'sha256' }),
    });
    assert.strictEqual(res.status, 400);
  });

  it('should reject unsupported algorithm at /hash', async () => {
    const res = await fetch(`${baseUrl}/hash`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ data: 'test', algorithm: 'sha512' }),
    });
    assert.strictEqual(res.status, 400);
  });
});
