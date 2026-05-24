const express = require('express');
const crypto = require('crypto');

const app = express();
app.use(express.json());

// Algorithm metadata — MD5 and SHA-1 are cryptographically broken for collision resistance
const ALGORITHM_INFO = [
  {
    name: 'md5',
    bits: 128,
    status: 'broken',
    deprecated: true,
    birthdayBound: Math.pow(2, 64),
    reason: 'Practical collisions demonstrated by Wang et al. (2004); avoid for all security uses',
  },
  {
    name: 'sha1',
    bits: 160,
    status: 'deprecated',
    deprecated: true,
    birthdayBound: Math.pow(2, 80),
    reason: 'SHAttered attack (2017) produced the first practical SHA-1 collision; deprecated by NIST',
  },
  {
    name: 'sha256',
    bits: 256,
    status: 'secure',
    deprecated: false,
    birthdayBound: Math.pow(2, 128),
    reason: 'No known practical attacks; current NIST recommendation',
  },
];

// Compute a birthday-attack collision on a 32-bit truncated MD5 at startup.
// Expected iterations ~82,000 (birthday bound for 2^32), runs in ~50ms.
// This is a live, computable proof that small hash output spaces are exploitable.
function computeBirthdayCollision() {
  const seen = new Map();
  let attempt = 0;
  while (true) {
    const input = `probe-${attempt}`;
    // Use only the first 8 hex chars (32 bits) of the MD5
    const truncatedHash = crypto.createHash('md5').update(input).digest('hex').slice(0, 8);
    if (seen.has(truncatedHash)) {
      const inputA = seen.get(truncatedHash);
      const inputB = input;
      const fullHashA = crypto.createHash('md5').update(inputA).digest('hex');
      const fullHashB = crypto.createHash('md5').update(inputB).digest('hex');
      return {
        inputA,
        inputB,
        truncatedBits: 32,
        truncatedHash,
        fullMd5A: fullHashA,
        fullMd5B: fullHashB,
        fullHashesMatch: fullHashA === fullHashB,
        attempts: attempt,
        explanation:
          'Birthday attack on 32-bit MD5 prefix: two distinct inputs sharing the same 4-byte hash prefix. ' +
          'Full MD5 hashes differ here, but the same math applies to the full 128-bit space — ' +
          'Wang et al. (2004) exploited MD5\'s internal structure to achieve full collisions.',
      };
    }
    seen.set(truncatedHash, input);
    attempt++;
  }
}

const birthdayResult = computeBirthdayCollision();

function hashData(data, algorithm) {
  return crypto.createHash(algorithm).update(data).digest('hex');
}

app.get('/health', (req, res) => {
  res.json({ status: 'ok' });
});

app.get('/algorithms', (req, res) => {
  res.json({ algorithms: ALGORITHM_INFO });
});

// Hash any input with a specified algorithm
app.post('/hash', (req, res) => {
  const { data, algorithm = 'sha256' } = req.body;
  if (!data) return res.status(400).json({ error: 'data is required' });
  const supported = ['md5', 'sha1', 'sha256'];
  if (!supported.includes(algorithm)) {
    return res.status(400).json({ error: `unsupported algorithm; use one of: ${supported.join(', ')}` });
  }
  res.json({ algorithm, data, hash: hashData(data, algorithm) });
});

// VULNERABLE endpoint — uses MD5 for hash verification
// MD5 is broken: an attacker who can produce a collision can forge verification
app.post('/verify-vulnerable', (req, res) => {
  const { data, expectedHash } = req.body;
  if (!data || !expectedHash) {
    return res.status(400).json({ error: 'data and expectedHash are required' });
  }
  const hash = hashData(data, 'md5');
  res.json({
    algorithm: 'md5',
    match: hash === expectedHash,
    hash,
    securityWarning: 'MD5 is cryptographically broken — collisions are practical to compute',
  });
});

// SAFE endpoint — uses SHA-256 for hash verification
// SHA-256 has a 2^128 birthday bound; no practical collision attack is known
app.post('/verify-safe', (req, res) => {
  const { data, expectedHash } = req.body;
  if (!data || !expectedHash) {
    return res.status(400).json({ error: 'data and expectedHash are required' });
  }
  const hash = hashData(data, 'sha256');
  res.json({ algorithm: 'sha256', match: hash === expectedHash, hash });
});

// Returns the pre-computed birthday attack result
app.get('/birthday-demo', (req, res) => {
  res.json(birthdayResult);
});

function start(port = 3000) {
  return new Promise((resolve) => {
    const server = app.listen(port, () => resolve(server));
  });
}

module.exports = { start };

if (require.main === module) {
  start(3000).then(() => console.log('Server running on port 3000'));
}
