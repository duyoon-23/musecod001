#!/usr/bin/env node
/**
 * 코딩001 - 오픈소스 암호화모델 테스트 CLI
 *
 * 목적: 학습/비교용. 실제 서비스 보안 설계가 아닙니다.
 * - Node.js 내장 crypto(OpenSSL)를 사용하므로 외부 패키지가 필요 없습니다.
 * - 실행 환경의 OpenSSL이 제공하는 암호 모델을 동적으로 조회합니다.
 * - 폐기/레거시 모델도 비교를 위해 포함하되, 출력에 보안 등급을 표시합니다.
 */
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

export const HASH_MODELS = [
  'md5', 'sha1', 'sha224', 'sha256', 'sha384', 'sha512',
  'sha512-224', 'sha512-256',
  'sha3-224', 'sha3-256', 'sha3-384', 'sha3-512',
  'blake2b512', 'blake2s256', 'ripemd160', 'sm3',
  'shake128', 'shake256', 'md5-sha1',
];

const AEAD_MODES = new Set(['gcm', 'ccm', 'ocb', 'siv', 'gcm-siv']);
const DEFAULT_PBKDF2_ITERATIONS = 600_000;
export const MAX_PBKDF2_ITERATIONS = 2_000_000;

export function securityLevel(model) {
  const m = String(model).toLowerCase();
  if (
    m.includes('ecb') || m.startsWith('des-') || m === 'des3' ||
    m.startsWith('rc4') || m.startsWith('rc2') || m.startsWith('bf-') ||
    m.startsWith('cast') || m.startsWith('idea') ||
    m.includes('md5') || m === 'sha1' || m.includes('ripemd') ||
    m.includes('pkcs1')
  ) return 'deprecated/insecure - 학습용으로만';
  if (/(gcm|ccm|ocb|siv)$/.test(m) || m === 'chacha20-poly1305') {
    return 'recommended AEAD';
  }
  if (['sha256', 'sha384', 'sha512', 'sha3-256', 'sha3-384', 'sha3-512', 'blake2b512', 'blake2s256'].includes(m)) {
    return 'recommended hash';
  }
  if (m.includes('wrap') || m.includes('xts') || m.includes('cts')) {
    return 'special-purpose - 용도 확인 필요';
  }
  if (/(cbc|cfb|ofb|ctr)$/.test(m) || m === 'chacha20') {
    return 'legacy/caution - 인증(MAC/AEAD) 없음';
  }
  return 'caution - 용도와 모드 확인 필요';
}

export function listCiphers() {
  return [...new Set(crypto.getCiphers().map((x) => x.toLowerCase()))].sort();
}

function cipherInfo(model) {
  const info = crypto.getCipherInfo(model);
  if (!info) throw new Error(`지원하지 않는 암호 모델입니다: ${model}\n'list' 명령으로 목록을 확인하세요.`);
  return info;
}

function parseArgs(argv) {
  const out = { _: [] };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a.startsWith('--')) {
      const key = a.slice(2);
      const next = argv[i + 1];
      if (next === undefined || next.startsWith('--')) out[key] = true;
      else { out[key] = next; i++; }
    } else out._.push(a);
  }
  return out;
}

function getPassword(args) {
  if (args['password-env']) {
    const v = process.env[args['password-env']];
    if (!v) throw new Error(`환경변수 ${args['password-env']}가 비어 있습니다.`);
    return v;
  }
  if (args.password) return String(args.password);
  return null;
}

/**
 * 추천 키 방식:
 * 1) 비밀번호 입력 -> PBKDF2-HMAC-SHA256 + 무작위 salt로 모델에 맞는 키 길이 유도
 * 2) 직접 키 입력 -> --key-hex / --key-base64, 길이가 정확히 맞아야 함
 * 3) 키 생성 -> genkey 명령
 * 주의: --password를 명령줄에 직접 쓰면 셸 기록에 남을 수 있습니다.
 *       실제 사용 시 --password-env를 권장합니다.
 */
function resolveKey({ model, args, salt = null, iterations = DEFAULT_PBKDF2_ITERATIONS }) {
  const info = cipherInfo(model);
  const keyLength = info.keyLength;
  if (args['key-hex']) {
    const key = Buffer.from(String(args['key-hex']), 'hex');
    if (key.length !== keyLength) throw new Error(`${model} 키 길이는 ${keyLength}바이트여야 합니다. 입력: ${key.length}바이트`);
    return { key, keyMethod: 'direct-hex', salt: null, iterations: null };
  }
  if (args['key-base64']) {
    const key = Buffer.from(String(args['key-base64']), 'base64');
    if (key.length !== keyLength) throw new Error(`${model} 키 길이는 ${keyLength}바이트여야 합니다. 입력: ${key.length}바이트`);
    return { key, keyMethod: 'direct-base64', salt: null, iterations: null };
  }
  const password = getPassword(args);
  if (!password) throw new Error('키가 필요합니다: --password-env <환경변수> (권장), --password <값>, --key-hex, --key-base64 중 하나를 사용하세요.');
  if (!Number.isInteger(iterations) || iterations < 1 || iterations > MAX_PBKDF2_ITERATIONS) {
    throw new Error(`PBKDF2 반복 횟수는 1 이상 ${MAX_PBKDF2_ITERATIONS} 이하여야 합니다. 입력: ${iterations}`);
  }
  const useSalt = salt ?? crypto.randomBytes(16);
  const key = crypto.pbkdf2Sync(password, useSalt, iterations, keyLength, 'sha256');
  return { key, keyMethod: 'password-pbkdf2-hmac-sha256', salt: useSalt, iterations };
}

function isAead(model, info) {
  return AEAD_MODES.has(info.mode) || model.toLowerCase() === 'chacha20-poly1305';
}

export function encryptSymmetric({ model, plaintext, args = {}, directKey = null }) {
  const info = cipherInfo(model);
  const resolved = directKey
    ? { key: directKey, keyMethod: 'direct-random(test)', salt: null, iterations: null }
    : resolveKey({ model, args });
  const iv = info.ivLength ? crypto.randomBytes(info.ivLength) : null;
  const options = isAead(model, info) ? { authTagLength: 16 } : undefined;
  const cipher = crypto.createCipheriv(model, resolved.key, iv, options);
  if (info.mode === 'wrap') cipher.setAutoPadding(false);
  const aad = args.aad ? Buffer.from(String(args.aad), 'utf8') : null;
  if (aad && isAead(model, info)) {
    if (info.mode === 'ccm') cipher.setAAD(aad, { plaintextLength: Buffer.byteLength(plaintext) });
    else cipher.setAAD(aad);
  } else if (info.mode === 'ccm') {
    // CCM은 AAD가 없어도 평문 길이를 먼저 알려야 하는 경우가 있습니다.
    try { cipher.setAAD(Buffer.alloc(0), { plaintextLength: Buffer.byteLength(plaintext) }); } catch {}
  }
  const ciphertext = Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final()]);
  const tag = isAead(model, info) ? cipher.getAuthTag() : null;
  return {
    type: 'symmetric-encryption',
    model,
    security: securityLevel(model),
    keyMethod: resolved.keyMethod,
    kdf: resolved.salt ? { name: 'PBKDF2-HMAC-SHA256', iterations: resolved.iterations, saltBase64: resolved.salt.toString('base64') } : null,
    ivBase64: iv ? iv.toString('base64') : null,
    tagBase64: tag ? tag.toString('base64') : null,
    aad: aad ? aad.toString('utf8') : null,
    ciphertextBase64: ciphertext.toString('base64'),
    ciphertextHex: ciphertext.toString('hex'),
    // 암호문은 바이너리이므로, 안전한 Text 표현은 Base64입니다.
    ciphertextText: ciphertext.toString('base64'),
    ciphertextTextEncoding: 'Base64',
    // UTF-8로 억지로 읽은 미리보기입니다. 깨진 문자가 생길 수 있고 복호화에 쓰면 안 됩니다.
    ciphertextUtf8Preview: ciphertext.toString('utf8'),
    ciphertextUtf8PreviewWarning: '손실 가능 미리보기 - 복호화에는 Base64/Hex를 사용하세요',
  };
}

export function decryptSymmetric({ result, args = {}, directKey = null }) {
  const model = result.model;
  const info = cipherInfo(model);
  let resolved;
  if (directKey) resolved = { key: directKey };
  else {
    const salt = result.kdf?.saltBase64 ? Buffer.from(result.kdf.saltBase64, 'base64') : null;
    const iterations = result.kdf?.iterations ?? DEFAULT_PBKDF2_ITERATIONS;
    resolved = resolveKey({ model, args, salt, iterations });
  }
  const iv = result.ivBase64 ? Buffer.from(result.ivBase64, 'base64') : null;
  const options = isAead(model, info) ? { authTagLength: 16 } : undefined;
  const decipher = crypto.createDecipheriv(model, resolved.key, iv, options);
  if (info.mode === 'wrap') decipher.setAutoPadding(false);
  const ciphertext = Buffer.from(result.ciphertextBase64, 'base64');
  if (isAead(model, info)) {
    if (result.aad) {
      if (info.mode === 'ccm') decipher.setAAD(Buffer.from(result.aad, 'utf8'), { plaintextLength: ciphertext.length });
      else decipher.setAAD(Buffer.from(result.aad, 'utf8'));
    } else if (info.mode === 'ccm') {
      try { decipher.setAAD(Buffer.alloc(0), { plaintextLength: ciphertext.length }); } catch {}
    }
    if (result.tagBase64) decipher.setAuthTag(Buffer.from(result.tagBase64, 'base64'));
  }
  const plaintext = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
  return plaintext.toString('utf8');
}

export function hashText({ model, text, outputLength = 32 }) {
  if (!HASH_MODELS.includes(model)) throw new Error(`지원하지 않는 해시 모델입니다: ${model}\n가능: ${HASH_MODELS.join(', ')}`);
  const h = crypto.createHash(model, model.startsWith('shake') ? { outputLength } : undefined);
  h.update(text, 'utf8');
  const digest = h.digest();
  return {
    type: 'hash (암호화가 아님, 복호화 불가)',
    model,
    security: securityLevel(model),
    digestBase64: digest.toString('base64'),
    digestHex: digest.toString('hex'),
    digestText: digest.toString('base64'),
    digestTextEncoding: 'Base64',
    digestUtf8Preview: digest.toString('utf8'),
    digestUtf8PreviewWarning: '손실 가능 미리보기 - 비교에는 Base64/Hex를 사용하세요',
  };
}

function printJson(obj) { console.log(JSON.stringify(obj, null, 2)); }

function usage() {
  console.log(`코딩001 암호화모델 테스트 CLI (학습/비교용)

사용법:
  node crypto-cli.mjs list
  node crypto-cli.mjs encrypt --model aes-256-gcm --text "hello" --password-env CRYPTO_PASSWORD
  node crypto-cli.mjs encrypt --model des-ede3-cbc --text "hello" --password "학습용비밀번호"
  node crypto-cli.mjs decrypt --file result.json --password-env CRYPTO_PASSWORD
  node crypto-cli.mjs hash --model sha256 --text "hello"
  node crypto-cli.mjs hmac --model sha256 --text "hello" --key "학습용키"
  node crypto-cli.mjs genkey --model aes-256-gcm
  node crypto-cli.mjs test-all --text "hello encryption models"
  node crypto-cli.mjs rsa-gen --out-prefix ./rsa-key
  node crypto-cli.mjs rsa-encrypt --public-key ./rsa-key-public.pem --text "hello" --padding oaep
  node crypto-cli.mjs rsa-decrypt --private-key ./rsa-key-private.pem --ciphertext-base64 "<값>" --padding oaep
  node crypto-cli.mjs x25519-gen --out-prefix ./x25519-key
  node crypto-cli.mjs x25519-encrypt --public-key ./x25519-key-public.pem --text "hello"
  node crypto-cli.mjs x25519-decrypt --private-key ./x25519-key-private.pem --file result.json

키 방식 추천: 비밀번호 + PBKDF2-HMAC-SHA256(무작위 salt, ${DEFAULT_PBKDF2_ITERATIONS}회)
주의: 폐기 모델(ECB, 3DES, MD5, SHA1 등)은 학습/비교용으로만 사용하세요.`);
}

async function main() {
  const [command, ...rest] = process.argv.slice(2);
  const args = parseArgs(rest);
  if (!command || command === 'help' || args.help) return usage();

  if (command === 'list') {
    const ciphers = listCiphers();
    printJson({
      cipherCount: ciphers.length,
      ciphers: ciphers.map((model) => ({ model, security: securityLevel(model), ...crypto.getCipherInfo(model) })),
      hashModels: HASH_MODELS.map((model) => ({ model, security: securityLevel(model) })),
      publicKey: ['RSA-OAEP', 'RSA-PKCS1-v1_5 (deprecated)', 'X25519 + HKDF + AES-256-GCM (hybrid)'],
    });
    return;
  }

  if (command === 'encrypt') {
    if (!args.model || args.text === undefined) throw new Error('--model과 --text가 필요합니다.');
    printJson(encryptSymmetric({ model: String(args.model), plaintext: String(args.text), args }));
    return;
  }

  if (command === 'decrypt') {
    let result;
    if (args.file) result = JSON.parse(fs.readFileSync(String(args.file), 'utf8'));
    else if (args.json) result = JSON.parse(String(args.json));
    else throw new Error('--file result.json 또는 --json \'<JSON>\'이 필요합니다.');
    printJson({ model: result.model, plaintext: decryptSymmetric({ result, args }) });
    return;
  }

  if (command === 'hash') {
    if (!args.model || args.text === undefined) throw new Error('--model과 --text가 필요합니다.');
    printJson(hashText({ model: String(args.model), text: String(args.text), outputLength: Number(args['output-length'] ?? 32) }));
    return;
  }

  if (command === 'hmac') {
    if (!args.model || args.text === undefined || !args.key) throw new Error('--model, --text, --key가 필요합니다.');
    const digest = crypto.createHmac(String(args.model), String(args.key)).update(String(args.text), 'utf8').digest();
    printJson({ type: 'HMAC (암호화가 아님, 인증용)', model: args.model, security: securityLevel(String(args.model)), digestBase64: digest.toString('base64'), digestHex: digest.toString('hex'), digestText: digest.toString('base64'), digestTextEncoding: 'Base64', digestUtf8Preview: digest.toString('utf8') });
    return;
  }

  if (command === 'genkey') {
    if (!args.model) throw new Error('--model이 필요합니다.');
    const info = cipherInfo(String(args.model));
    const key = crypto.randomBytes(info.keyLength);
    printJson({ model: args.model, keyLengthBytes: info.keyLength, keyHex: key.toString('hex'), keyBase64: key.toString('base64'), warning: '키를 안전하게 보관하세요. 학습용 출력입니다.' });
    return;
  }

  if (command === 'test-all') {
    const text = String(args.text ?? 'hello encryption models - 코딩001');
    const results = [];
    for (const model of listCiphers()) {
      // 키 래핑 전용/역연산 모델은 일반 평문 암호화와 입력 조건이 달라 제외합니다.
      if ((model.includes('wrap') && !model.includes('wrap-pad')) || model.includes('wrap-inv')) {
        results.push({ model, security: securityLevel(model), status: 'skip/error', reason: '키 래핑 전용 또는 역연산 모델이라 일반 평문 테스트에서 제외' });
        continue;
      }
      try {
        const info = cipherInfo(model);
        const key = crypto.randomBytes(info.keyLength);
        const enc = encryptSymmetric({ model, plaintext: text, directKey: key });
        const dec = decryptSymmetric({ result: enc, directKey: key });
        results.push({ model, security: securityLevel(model), status: dec === text ? 'pass' : 'mismatch' });
      } catch (e) {
        results.push({ model, security: securityLevel(model), status: 'skip/error', reason: e.message });
      }
    }
    const pass = results.filter((r) => r.status === 'pass').length;
    printJson({ text, totalCipherNames: results.length, pass, skipOrError: results.length - pass, results });
    return;
  }

  if (command === 'rsa-gen') {
    const prefix = String(args['out-prefix'] ?? './rsa-key');
    const bits = Number(args.bits ?? 2048);
    const { publicKey, privateKey } = crypto.generateKeyPairSync('rsa', {
      modulusLength: bits,
      publicKeyEncoding: { type: 'spki', format: 'pem' },
      privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
    });
    fs.mkdirSync(path.dirname(path.resolve(prefix)), { recursive: true });
    fs.writeFileSync(`${prefix}-public.pem`, publicKey);
    fs.writeFileSync(`${prefix}-private.pem`, privateKey, { mode: 0o600 });
    printJson({ type: 'RSA keypair', bits, publicKeyFile: `${prefix}-public.pem`, privateKeyFile: `${prefix}-private.pem`, warning: '개인키 파일을 외부에 공유하지 마세요.' });
    return;
  }

  if (command === 'rsa-encrypt' || command === 'rsa-decrypt') {
    const paddingName = String(args.padding ?? 'oaep').toLowerCase();
    const padding = paddingName === 'pkcs1' ? crypto.constants.RSA_PKCS1_PADDING : crypto.constants.RSA_PKCS1_OAEP_PADDING;
    if (command === 'rsa-encrypt') {
      if (!args['public-key'] || args.text === undefined) throw new Error('--public-key와 --text가 필요합니다.');
      const ct = crypto.publicEncrypt({ key: fs.readFileSync(String(args['public-key']), 'utf8'), padding, oaepHash: 'sha256' }, Buffer.from(String(args.text), 'utf8'));
      printJson({ type: 'RSA encryption', model: paddingName === 'pkcs1' ? 'RSA-PKCS1-v1_5' : 'RSA-OAEP-SHA256', security: securityLevel(paddingName === 'pkcs1' ? 'pkcs1' : 'rsa-oaep'), ciphertextBase64: ct.toString('base64'), ciphertextHex: ct.toString('hex'), ciphertextText: ct.toString('base64'), ciphertextTextEncoding: 'Base64', ciphertextUtf8Preview: ct.toString('utf8') });
    } else {
      if (!args['private-key'] || !args['ciphertext-base64']) throw new Error('--private-key와 --ciphertext-base64가 필요합니다.');
      const pt = crypto.privateDecrypt({ key: fs.readFileSync(String(args['private-key']), 'utf8'), padding, oaepHash: 'sha256' }, Buffer.from(String(args['ciphertext-base64']), 'base64'));
      printJson({ type: 'RSA decryption', plaintext: pt.toString('utf8') });
    }
    return;
  }

  if (command === 'x25519-gen') {
    const prefix = String(args['out-prefix'] ?? './x25519-key');
    const { publicKey, privateKey } = crypto.generateKeyPairSync('x25519', {
      publicKeyEncoding: { type: 'spki', format: 'pem' },
      privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
    });
    fs.mkdirSync(path.dirname(path.resolve(prefix)), { recursive: true });
    fs.writeFileSync(`${prefix}-public.pem`, publicKey);
    fs.writeFileSync(`${prefix}-private.pem`, privateKey, { mode: 0o600 });
    printJson({ type: 'X25519 keypair', publicKeyFile: `${prefix}-public.pem`, privateKeyFile: `${prefix}-private.pem`, warning: '개인키 파일을 외부에 공유하지 마세요.' });
    return;
  }

  if (command === 'x25519-encrypt') {
    if (!args['public-key'] || args.text === undefined) throw new Error('--public-key와 --text가 필요합니다.');
    const recipientPublic = crypto.createPublicKey(fs.readFileSync(String(args['public-key']), 'utf8'));
    const ephemeral = crypto.generateKeyPairSync('x25519');
    const shared = crypto.diffieHellman({ privateKey: ephemeral.privateKey, publicKey: recipientPublic });
    const salt = crypto.randomBytes(16);
    const key = Buffer.from(crypto.hkdfSync('sha256', shared, salt, 'koding001-x25519-aes256gcm', 32));
    const enc = encryptSymmetric({ model: 'aes-256-gcm', plaintext: String(args.text), directKey: key });
    printJson({
      type: 'X25519 hybrid encryption',
      model: 'X25519 + HKDF-SHA256 + AES-256-GCM',
      security: 'recommended hybrid',
      ephemeralPublicKeyPem: ephemeral.publicKey.export({ type: 'spki', format: 'pem' }),
      hkdfSaltBase64: salt.toString('base64'),
      ivBase64: enc.ivBase64,
      tagBase64: enc.tagBase64,
      ciphertextBase64: enc.ciphertextBase64,
      ciphertextHex: enc.ciphertextHex,
      ciphertextText: enc.ciphertextText,
      ciphertextTextEncoding: enc.ciphertextTextEncoding,
      ciphertextUtf8Preview: enc.ciphertextUtf8Preview,
    });
    return;
  }

  if (command === 'x25519-decrypt') {
    if (!args['private-key'] || !args.file) throw new Error('--private-key와 --file result.json이 필요합니다.');
    const result = JSON.parse(fs.readFileSync(String(args.file), 'utf8'));
    const privateKey = crypto.createPrivateKey(fs.readFileSync(String(args['private-key']), 'utf8'));
    const ephemeralPublic = crypto.createPublicKey(result.ephemeralPublicKeyPem);
    const shared = crypto.diffieHellman({ privateKey, publicKey: ephemeralPublic });
    const key = Buffer.from(crypto.hkdfSync('sha256', shared, Buffer.from(result.hkdfSaltBase64, 'base64'), 'koding001-x25519-aes256gcm', 32));
    const plaintext = decryptSymmetric({ result: { ...result, model: 'aes-256-gcm' }, directKey: key });
    printJson({ type: 'X25519 hybrid decryption', plaintext });
    return;
  }

  throw new Error(`알 수 없는 명령입니다: ${command}`);
}

const isMain = process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (isMain) {
  main().catch((e) => { console.error(`오류: ${e.message}`); process.exit(1); });
}
