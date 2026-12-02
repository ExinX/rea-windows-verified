import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, writeFileSync, readdirSync, readFileSync, rmSync, statSync, unlinkSync } from 'node:fs';
import { tmpdir, userInfo } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { execFileSync, spawnSync } from 'node:child_process';

const runner = resolve('scripts/rea-win-check.mjs');
const fixtureScript = `
import readline from 'node:readline';

for await (const line of readline.createInterface({input: process.stdin})) {
  const message = JSON.parse(line);
  if (!message.id) continue;

  let result;
  if (message.method === 'initialize') {
    result = {serverInfo: {name: 'fixture', version: '6.5.0', description: 'fixture-private-identity'}, protocolVersion: '2024-11-05'};
    console.error('fixture-private-stderr');
  } else if (message.method === 'tools/list') {
    result = {tools: []};
  } else if (message.params.name === 'inspect_pcap_capture') {
    result = {isError: true, content: [{type: 'text', text: 'fixture-private-error'}]};
  } else if (message.params.name === 'inspect_wasm_artifact') {
    result = {content: [{type: 'text', text: JSON.stringify({evidence_id: 'ev_fixture', payload: 'fixture-private-payload' + 'x'.repeat(50000)})}]};
  } else {
    const args = message.params.arguments;
    result = {isError: !(args.left.evidence_id === 'ev_fixture' && args.right.evidence_id === 'ev_fixture' && args.scope === 'both'), content: []};
  }
  console.log(JSON.stringify({id: message.id, result}));
}
`;

function fixture(t) {
  const directory = mkdtempSync(join(tmpdir(), 'rea-run-'));
  t.after(() => rmSync(directory, { recursive: true, force: true }));
  const entry = join(directory, 'fake.mjs');
  writeFileSync(entry, fixtureScript);
  const args = [runner, '--entry', entry, '--pcap', join(directory, 'fixture-private-input.pcap'), '--wasm', join(directory, 'a.wasm')];
  return {
    output: join(directory, 'runs'),
    run: (...options) => spawnSync(process.execPath, [...args, ...options], { encoding: 'utf8' })
  };
}

test('default evidence summarizes a real run without persisting tool payloads', t => {
  const { output, run } = fixture(t);
  const result = run('--output', output);
  assert.equal(result.status, 1, result.stderr);
  assert.match(result.stdout, /PASS: WASM/);
  assert.match(result.stderr, /FAIL: Packet/);
  assert.doesNotMatch(result.stdout + result.stderr, /fixture-private-/);

  const raw = readFileSync(join(output, readdirSync(output)[0]), 'utf8');
  assert.doesNotMatch(raw, /fixture-private-/);
  const log = raw.trim().split('\n').map(JSON.parse);
  assert.equal(log.find(event => event.type === 'identity').version, '6.5.0');
  assert.equal(log.find(event => event.type === 'summary').status, 'failed');
  assert.ok(log.some(event => event.type === 'request' && event.tool === 'compare_wasm_interfaces'));
  assert.ok(log.some(event => event.type === 'response'));
});

test('full transcripts require opt-in and a private destination', t => {
  const { output, run } = fixture(t);
  const rejected = run('--full-evidence', '--output', output);
  assert.notEqual(rejected.status, 0);
  assert.match(rejected.stderr, /cannot be combined with --output/);

  const result = run('--full-evidence');
  assert.equal(result.status, 1, result.stderr);
  assert.match(result.stdout, /PASS: WASM/, result.stderr);
  const path = result.stdout.match(/^Full evidence: (.+)$/m)?.[1];
  assert.ok(path, result.stderr);
  t.after(() => unlinkSync(path));
  assert.equal(dirname(path), join(userInfo().homedir, '.rea-evidence'));
  const raw = readFileSync(path, 'utf8');
  for (const kind of ['identity', 'stderr', 'error', 'payload', 'input']) {
    assert.ok(raw.includes(`fixture-private-${kind}`), kind);
  }
  assert.doesNotMatch(result.stdout + result.stderr, /fixture-private-/);
  if (process.platform === 'win32') {
    const script = `
      $ErrorActionPreference = 'Stop'
      $user = [Security.Principal.WindowsIdentity]::GetCurrent().User
      $acl = [IO.File]::GetAccessControl($env:REA_TEST_EVIDENCE_FILE)
      $rules = @($acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier]))
      if ($rules.Count -ne 1 -or $rules[0].IdentityReference -ne $user -or
          $rules[0].AccessControlType -ne 'Allow') { exit 1 }
    `;
    execFileSync('powershell.exe', ['-NoProfile', '-NonInteractive', '-Command', script], {
      env: { ...process.env, REA_TEST_EVIDENCE_FILE: path }, windowsHide: true
    });
  } else {
    assert.equal(statSync(dirname(path)).mode & 0o777, 0o700);
    assert.equal(statSync(path).mode & 0o777, 0o600);
  }
});
