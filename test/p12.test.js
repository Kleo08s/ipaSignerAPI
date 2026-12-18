const assert = require('node:assert/strict');
const { execFileSync, spawnSync } = require('node:child_process');
const { mkdtemp, rm } = require('node:fs/promises');
const os = require('node:os');
const path = require('node:path');
const test = require('node:test');
const { changeP12Password, verifyP12 } = require('../lib/p12');

test('changes the P12 password and rejects an incorrect current password', async (t) => {
  const dir = await mkdtemp(path.join(os.tmpdir(), 'ipa-signer-p12-test-'));
  t.after(() => rm(dir, { recursive: true, force: true }));

  const keyPath = path.join(dir, 'key.pem');
  const certPath = path.join(dir, 'cert.pem');
  const p12Path = path.join(dir, 'cert.p12');

  execFileSync('openssl', [
    'req', '-x509', '-newkey', 'rsa:2048', '-nodes',
    '-keyout', keyPath, '-out', certPath,
    '-subj', '/CN=ipaSignerAPI-test', '-days', '1',
  ], { stdio: 'ignore' });
  execFileSync('openssl', [
    'pkcs12', '-export', '-inkey', keyPath, '-in', certPath,
    '-out', p12Path, '-passout', 'pass:current-password',
  ], { stdio: 'ignore' });

  assert.equal(await verifyP12(p12Path, 'current-password'), true);
  assert.equal(await verifyP12(p12Path, 'incorrect-password'), false);

  const legacyPath = path.join(dir, 'cert-legacy.p12');
  const legacyExport = spawnSync('openssl', [
    'pkcs12', '-export', '-legacy', '-inkey', keyPath, '-in', certPath,
    '-out', legacyPath, '-passout', 'pass:current-password',
  ], { encoding: 'utf8' });
  if (legacyExport.status === 0) {
    assert.equal(await verifyP12(legacyPath, 'current-password'), true);
    assert.equal(await verifyP12(legacyPath, 'incorrect-password'), false);
    const changedLegacyPath = await changeP12Password(
      legacyPath, 'current-password', 'new-password', dir
    );
    assert.doesNotThrow(() => execFileSync('openssl', [
      'pkcs12', '-in', changedLegacyPath, '-noout', '-passin', 'pass:new-password',
    ], { stdio: 'ignore' }));
  } else if (!/unknown option|unrecognized option/i.test(legacyExport.stderr)) {
    throw new Error(`Failed to generate legacy P12: ${legacyExport.stderr}`);
  }

  const changedPath = await changeP12Password(p12Path, 'current-password', 'new-password', dir);
  assert.doesNotThrow(() => execFileSync('openssl', [
    'pkcs12', '-in', changedPath, '-noout', '-passin', 'pass:new-password',
  ], { stdio: 'ignore' }));
  assert.throws(() => execFileSync('openssl', [
    'pkcs12', '-in', changedPath, '-noout', '-passin', 'pass:current-password',
  ], { stdio: 'ignore' }));

  await assert.rejects(
    changeP12Password(p12Path, 'incorrect-password', 'another-password', dir),
    (error) => error.status === 400
  );
});
