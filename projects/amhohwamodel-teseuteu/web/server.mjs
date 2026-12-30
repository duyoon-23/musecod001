#!/usr/bin/env node
/**
 * 코딩001 암호화모델 테스트 - 독립 웹 소스
 * 실행: NODE_OPTIONS=--openssl-legacy-provider node web/server.mjs
 * 접속: http://127.0.0.1:8787
 * 학습/비교용입니다. 실제 비밀값을 입력하지 마세요. 서버는 localhost에만 바인딩합니다.
 */
import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import crypto from 'node:crypto';
import { listCiphers, securityLevel, encryptSymmetric, decryptSymmetric, hashText, HASH_MODELS } from '../crypto-cli.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PUBLIC_DIR = path.join(__dirname, 'public');
const PORT = Number(process.env.PORT ?? 8787);

/**
 * 학습용 세대 분류입니다. 공식 표준 분류가 아닙니다.
 * 0세대: 고전/폐기 중심, 1세대: 표준 블록암호, 2세대: AEAD, 3세대: 현대 하이브리드/해시
 */
export function generationOf(model) {
  const m = model.toLowerCase();
  if (m.includes('x25519')) return '3세대 현대 하이브리드';
  if (/(gcm|ccm|ocb|siv)/.test(m) || m === 'chacha20-poly1305') return '2세대 인증 암호화(AEAD)';
  if (
    m.startsWith('des') || m.startsWith('rc4') || m.startsWith('rc2') ||
    m.startsWith('bf-') || m.startsWith('cast') || m.startsWith('idea') ||
    m.includes('ecb') || m === 'md5' || m === 'sha1' || m.includes('ripemd')
  ) return '0세대 고전·폐기 중심';
  if (m.startsWith('sha3') || m.startsWith('blake2') || m.startsWith('shake')) return '3세대 현대 해시';
  return '1세대 표준 블록암호·해시';
}

export function isDeprecated(model) {
  return securityLevel(model).startsWith('deprecated');
}

function modelCatalog() {
  const ciphers = listCiphers().map((model) => ({
    model,
    type: 'cipher',
    generation: generationOf(model),
    deprecated: isDeprecated(model),
    security: securityLevel(model),
    ...crypto.getCipherInfo(model),
  }));
  const hashes = HASH_MODELS.map((model) => ({
    model,
    type: 'hash',
    generation: generationOf(model),
    deprecated: isDeprecated(model),
    security: securityLevel(model),
  }));
  return [...ciphers, ...hashes];
}

function sendJson(res, status, obj) {
  const body = JSON.stringify(obj, null, 2);
  res.writeHead(status, { 'content-type': 'application/json; charset=utf-8' });
  res.end(body);
}

const MAX_BODY_BYTES = 1_048_576; // 1 MiB

async function readJson(req) {
  const chunks = [];
  let total = 0;
  for await (const chunk of req) {
    total += chunk.length;
    if (total > MAX_BODY_BYTES) throw new Error(`요청 본문이 너무 큽니다. 최대 ${MAX_BODY_BYTES}바이트까지 허용합니다.`);
    chunks.push(chunk);
  }
  return JSON.parse(Buffer.concat(chunks).toString('utf8') || '{}');
}

const MIME = { '.html': 'text/html; charset=utf-8', '.js': 'text/javascript; charset=utf-8', '.css': 'text/css; charset=utf-8' };

const server = http.createServer(async (req, res) => {
  try {
    const url = new URL(req.url, 'http://127.0.0.1');
    if (url.pathname === '/api/models') return sendJson(res, 200, { models: modelCatalog() });
    if (url.pathname === '/api/encrypt' && req.method === 'POST') {
      const { model, text, password, keyHex } = await readJson(req);
      if (HASH_MODELS.includes(model)) return sendJson(res, 200, hashText({ model, text: String(text ?? '') }));
      const args = keyHex ? { 'key-hex': keyHex } : { password: String(password ?? '') };
      return sendJson(res, 200, encryptSymmetric({ model, plaintext: String(text ?? ''), args }));
    }
    if (url.pathname === '/api/decrypt' && req.method === 'POST') {
      const { result, password, keyHex } = await readJson(req);
      const args = keyHex ? { 'key-hex': keyHex } : { password: String(password ?? '') };
      return sendJson(res, 200, { model: result.model, plaintext: decryptSymmetric({ result, args }) });
    }
    const file = url.pathname === '/' ? 'index.html' : url.pathname.slice(1);
    const filePath = path.join(PUBLIC_DIR, path.basename(file));
    if (!fs.existsSync(filePath)) { res.writeHead(404); return res.end('not found'); }
    res.writeHead(200, { 'content-type': MIME[path.extname(filePath)] ?? 'text/plain; charset=utf-8' });
    res.end(fs.readFileSync(filePath));
  } catch (e) {
    sendJson(res, 400, { error: e.message });
  }
});

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  server.listen(PORT, '127.0.0.1', () => {
    console.log(`암호화모델 테스트 웹: http://127.0.0.1:${PORT}`);
    console.log('학습/비교용입니다. 실제 비밀값을 입력하지 마세요.');
  });
}
