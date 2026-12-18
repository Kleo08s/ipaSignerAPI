const { execFile } = require('node:child_process');
const fs = require('node:fs');
const fsp = fs.promises;
const path = require('node:path');

const MB = 1024 * 1024;
const WRONG_PASSWORD = 'P12 password wrong (or the file is corrupted)';
const isMacFailure = (stderr) => /mac verify (?:failure|error)|invalid password/i.test(stderr);

function httpError(status, message) {
  return Object.assign(new Error(message), { status });
}

function openssl(args, env) {
  return new Promise((resolve) => {
    execFile(
      'openssl',
      args,
      { env: { ...process.env, ...env }, timeout: 30 * 1000, maxBuffer: MB },
      (err, _stdout, stderr) => resolve({
        ok: !err,
        missing: err?.code === 'ENOENT',
        stderr: String(stderr || ''),
      })
    );
  });
}

async function verifyP12(p12Path, password) {
  const args = ['pkcs12', '-in', p12Path, '-nokeys', '-noout', '-passin', 'env:P12_PASS'];
  let result = await openssl(args, { P12_PASS: password });
  if (result.missing) throw httpError(500, 'OpenSSL is not installed');
  if (result.ok) return true;
  const standardError = result.stderr;

  result = await openssl([...args, '-legacy'], { P12_PASS: password });
  if (result.missing) throw httpError(500, 'OpenSSL is not installed');
  if (result.ok) return true;
  if (isMacFailure(standardError) || isMacFailure(result.stderr)) return false;
  throw httpError(400, `p12 file unreadable: ${result.stderr.trim().slice(-300)}`);
}

async function checkP12(p12Path, password, jobDir) {
  const base = ['pkcs12', '-in', p12Path, '-nokeys', '-noout', '-passin', 'env:P12_PASS'];

  let result = await openssl(base, { P12_PASS: password });
  if (result.missing || result.ok) return p12Path;
  const standardError = result.stderr;

  result = await openssl([...base, '-legacy'], { P12_PASS: password });
  if (!result.ok) {
    if (result.missing) throw httpError(500, 'OpenSSL is not installed');
    if (isMacFailure(standardError) || isMacFailure(result.stderr)) {
      throw httpError(400, WRONG_PASSWORD);
    }
    throw httpError(400, `p12 file unreadable: ${result.stderr.trim().slice(-300)}`);
  }

  const pem = path.join(jobDir, 'tmp.pem');
  const modern = path.join(jobDir, 'cert-modern.p12');
  try {
    const converted = await openssl(
      ['pkcs12', '-in', p12Path, '-legacy', '-nodes', '-passin', 'env:P12_PASS', '-out', pem],
      { P12_PASS: password }
    );
    if (converted.missing) throw httpError(500, 'OpenSSL is not installed');
    if (!converted.ok) {
      throw httpError(400, `p12 conversion failed: ${converted.stderr.trim().slice(-300)}`);
    }

    const exported = await openssl(
      ['pkcs12', '-export', '-in', pem, '-out', modern, '-passout', 'env:P12_PASS'],
      { P12_PASS: password }
    );
    if (exported.missing) throw httpError(500, 'OpenSSL is not installed');
    if (!exported.ok) {
      throw httpError(400, `p12 conversion failed: ${exported.stderr.trim().slice(-300)}`);
    }
  } finally {
    await fsp.rm(pem, { force: true });
  }
  return modern;
}

async function changeP12Password(p12Path, password, newPassword, jobDir) {
  const readablePath = await checkP12(p12Path, password, jobDir);
  const pem = path.join(jobDir, 'password-change.pem');
  const changedPath = path.join(jobDir, 'cert-password-changed.p12');

  try {
    const decrypted = await openssl(
      ['pkcs12', '-in', readablePath, '-nodes', '-passin', 'env:P12_PASS', '-out', pem],
      { P12_PASS: password }
    );
    if (decrypted.missing) throw httpError(500, 'OpenSSL is not installed');
    if (!decrypted.ok) {
      if (isMacFailure(decrypted.stderr)) throw httpError(400, WRONG_PASSWORD);
      throw httpError(400, `p12 file unreadable: ${decrypted.stderr.trim().slice(-300)}`);
    }

    const exported = await openssl(
      ['pkcs12', '-export', '-in', pem, '-out', changedPath, '-passout', 'env:P12_NEW_PASS'],
      { P12_NEW_PASS: newPassword }
    );
    if (exported.missing) throw httpError(500, 'OpenSSL is not installed');
    if (!exported.ok) {
      throw httpError(400, `p12 password change failed: ${exported.stderr.trim().slice(-300)}`);
    }
  } finally {
    await fsp.rm(pem, { force: true });
  }

  return changedPath;
}

module.exports = { checkP12, changeP12Password, verifyP12 };
