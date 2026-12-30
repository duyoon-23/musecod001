import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import crypto from 'node:crypto';
import { listCiphers, securityLevel, encryptSymmetric, decryptSymmetric, hashText, HASH_MODELS } from './projects/amhohwamodel-teseuteu/crypto-cli.mjs';
import { generationOf, isDeprecated } from './projects/amhohwamodel-teseuteu/web/server.mjs';

const root = path.dirname(fileURLToPath(import.meta.url));
const publicDir = path.join(root, 'public');
const dataFile = path.join(root, 'data', 'projects.json');
const backupFile = `${dataFile}.bak`;
const port = Number(process.env.PORT || 8788);
const host = process.env.HOST || '127.0.0.1';
const deployMode = host !== '127.0.0.1' && host !== 'localhost';
const adminPassword = process.env.ADMIN_PASSWORD || '';
if (!Number.isInteger(port) || port < 1 || port > 65535) {
  console.error(`PORT 값이 올바르지 않습니다: ${process.env.PORT}`);
  process.exit(1);
}
const MAX_BODY = 1024 * 1024;

function initialProjects() {
  return [{
    id: 1,
    name: '암호화모델 테스트',
    slug: 'amhohwamodel-teseuteu',
    url: '/projects/amhohwamodel-teseuteu/',
    category: '보안 도구',
    description: '오픈소스 암호화모델 테스트. 평문과 키를 입력하고 세대별·폐기모델 그룹에서 암호화모델을 선택해 출력값을 확인합니다.',
    status: 'ready',
    favorite: false,
    sortOrder: 0,
    useCount: 0,
    lastUsedAt: null,
    registeredAt: new Date().toISOString(),
  }];
}

function readProjectFile(file) {
  const parsed = JSON.parse(fs.readFileSync(file, 'utf8'));
  if (!Array.isArray(parsed)) throw new Error('프로젝트 데이터 형식이 올바르지 않습니다.');
  return parsed;
}

function loadProjects() {
  if (fs.existsSync(dataFile)) {
    try {
      return readProjectFile(dataFile);
    } catch {
      // 손상된 등록 목록을 조용히 덮어쓰지 않습니다. 백업이 있으면 복원하고,
      // 없으면 손상 파일을 그대로 보존한 뒤 첫 프로젝트로 시작합니다.
      if (fs.existsSync(backupFile)) {
        try {
          const restored = readProjectFile(backupFile);
          saveProjects(restored, { keepBackup: true });
          console.warn('data/projects.json이 손상되어 projects.json.bak에서 복원했습니다.');
          return restored;
        } catch {}
      }
      const stamp = new Date().toISOString().replace(/[:.]/g, '-');
      const preserved = `${dataFile}.corrupt-${stamp}`;
      fs.renameSync(dataFile, preserved);
      console.warn(`손상된 등록 파일을 보존했습니다: ${path.basename(preserved)}`);
    }
  }
  const projects = initialProjects();
  saveProjects(projects);
  return projects;
}

function saveProjects(projects, { keepBackup = false } = {}) {
  fs.mkdirSync(path.dirname(dataFile), { recursive: true });
  const tmpFile = `${dataFile}.tmp-${process.pid}`;
  fs.writeFileSync(tmpFile, JSON.stringify(projects, null, 2) + '\n');
  if (!keepBackup && fs.existsSync(dataFile)) {
    try { readProjectFile(dataFile); fs.copyFileSync(dataFile, backupFile); } catch {}
  }
  fs.renameSync(tmpFile, dataFile);
}

function sendJson(res, status, value) {
  const body = JSON.stringify(value);
  res.writeHead(status, { 'content-type': 'application/json; charset=utf-8', 'content-length': Buffer.byteLength(body) });
  res.end(body);
}

function readJson(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let size = 0;
    req.on('data', (chunk) => {
      size += chunk.length;
      if (size > MAX_BODY) {
        reject(new Error('요청 본문이 너무 큽니다.'));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      try { resolve(chunks.length ? JSON.parse(Buffer.concat(chunks).toString('utf8')) : {}); }
      catch { reject(new Error('JSON 형식이 올바르지 않습니다.')); }
    });
    req.on('error', reject);
  });
}

function cleanProject(input, base = {}) {
  const name = String(input.name ?? base.name ?? '').trim();
  if (!name) throw new Error('프로젝트 이름이 필요합니다.');
  const status = ['ready', 'active', 'paused'].includes(input.status ?? base.status)
    ? (input.status ?? base.status) : 'ready';
  const url = String(input.url ?? base.url ?? '').trim().slice(0, 1000);
  if (url && !/^https?:\/\//i.test(url) && !(url.startsWith('/') && !url.startsWith('//') && !url.startsWith('/\\'))) {
    throw new Error('실행 링크는 http(s) 주소나 /로 시작하는 내부 경로만 등록할 수 있습니다.');
  }
  return {
    ...base,
    name: name.slice(0, 120),
    slug: String(input.slug ?? base.slug ?? '').trim().slice(0, 120),
    url,
    category: String(input.category ?? base.category ?? '기타').trim().slice(0, 80) || '기타',
    description: String(input.description ?? base.description ?? '').trim().slice(0, 1000),
    status,
  };
}

const mime = {
  '.html': 'text/html; charset=utf-8', '.js': 'text/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8', '.json': 'application/json; charset=utf-8',
  '.txt': 'text/plain; charset=utf-8', '.svg': 'image/svg+xml',
  '.png': 'image/png', '.jpg': 'image/jpeg', '.jpeg': 'image/jpeg',
  '.gif': 'image/gif', '.webp': 'image/webp', '.ico': 'image/x-icon',
  '.woff': 'font/woff', '.woff2': 'font/woff2', '.wasm': 'application/wasm',
};
// projects/<slug>/ 아래에 둔 완료 프로젝트를 메뉴에서 바로 실행할 수 있게
// 정적 파일만 제공합니다. public/ 폴더가 있으면 그 안만, 없으면 프로젝트
// 폴더의 웹 파일(위 확장자)만 열고, 경로 탈출과 심볼릭 링크 우회는 막습니다.
function handleLocalProject(req, res, url) {
  if (req.method !== 'GET' && req.method !== 'HEAD') return sendJson(res, 405, { error: '지원하지 않는 요청입니다.' });
  let decoded;
  try { decoded = decodeURIComponent(url.pathname); } catch { return sendJson(res, 400, { error: '주소가 올바르지 않습니다.' }); }
  if (decoded.includes(String.fromCharCode(92)) || decoded.includes(String.fromCharCode(0))) return sendJson(res, 400, { error: '주소가 올바르지 않습니다.' });
  const parts = decoded.split('/').filter(Boolean); // ['projects', slug, ...sub]
  const slug = parts[1] || '';
  // 폴더 이름은 한글 등 유니코드 문자도 허용합니다(예: projects/새프로젝트/).
  // 점으로 시작하는 이름과 '..'는 경로 탈출·숨김 파일 방지를 위해 막습니다.
  if (!/^[\p{L}\p{N}][\p{L}\p{N}._-]*$/u.test(slug) || slug.includes('..')) {
    res.writeHead(404, { 'content-type': 'text/plain; charset=utf-8' });
    return res.end('찾을 수 없습니다.');
  }
  const projectDir = path.join(root, 'projects', slug);
  const publicSub = path.join(projectDir, 'public');
  const staticRoot = fs.existsSync(publicSub) && fs.statSync(publicSub).isDirectory() ? publicSub : projectDir;
  const subParts = parts.slice(2);
  if (subParts.length === 0 || decoded.endsWith('/')) subParts.push('index.html');
  if (subParts.some((part) => part === '..' || part === 'node_modules' || part.startsWith('.'))) {
    res.writeHead(404, { 'content-type': 'text/plain; charset=utf-8' });
    return res.end('찾을 수 없습니다.');
  }
  const filePath = path.resolve(staticRoot, ...subParts);
  const ext = path.extname(filePath).toLowerCase();
  let realRoot, realFile;
  try {
    realRoot = fs.realpathSync(staticRoot);
    realFile = fs.realpathSync(filePath);
  } catch {
    res.writeHead(404, { 'content-type': 'text/plain; charset=utf-8' });
    return res.end('찾을 수 없습니다.');
  }
  if (!(realFile === realRoot || realFile.startsWith(realRoot + path.sep)) || !mime[ext] || !fs.statSync(realFile).isFile()) {
    res.writeHead(404, { 'content-type': 'text/plain; charset=utf-8' });
    return res.end('찾을 수 없습니다.');
  }
  res.writeHead(200, { 'content-type': mime[ext], 'content-length': fs.statSync(realFile).size });
  if (req.method === 'HEAD') return res.end();
  return fs.createReadStream(realFile).pipe(res);
}


const ENC_PREFIX = '/projects/amhohwamodel-teseuteu';
const encPublicDir = path.join(root, 'projects', 'amhohwamodel-teseuteu', 'web', 'public');
function encModelCatalog() {
  const ciphers = listCiphers().map((model) => ({ model, type: 'cipher', generation: generationOf(model), deprecated: isDeprecated(model), security: securityLevel(model), ...crypto.getCipherInfo(model) }));
  const hashes = HASH_MODELS.map((model) => ({ model, type: 'hash', generation: generationOf(model), deprecated: isDeprecated(model), security: securityLevel(model) }));
  return [...ciphers, ...hashes];
}
async function handleEncryption(req, res, url) {
  const sub = url.pathname.slice(ENC_PREFIX.length) || '/';
  if (sub === '/api/models' && req.method === 'GET') return sendJson(res, 200, { models: encModelCatalog() });
  if (sub === '/api/encrypt' && req.method === 'POST') {
    const { model, text, password, keyHex } = await readJson(req);
    if (HASH_MODELS.includes(model)) return sendJson(res, 200, hashText({ model, text: String(text ?? '') }));
    const args = keyHex ? { 'key-hex': keyHex } : { password: String(password ?? '') };
    return sendJson(res, 200, encryptSymmetric({ model, plaintext: String(text ?? ''), args }));
  }
  if (sub === '/api/decrypt' && req.method === 'POST') {
    const { result, password, keyHex } = await readJson(req);
    const args = keyHex ? { 'key-hex': keyHex } : { password: String(password ?? '') };
    return sendJson(res, 200, { model: result.model, plaintext: decryptSymmetric({ result, args }) });
  }
  if (req.method !== 'GET') return sendJson(res, 405, { error: '지원하지 않는 요청입니다.' });
  const fileName = sub === '/' ? 'index.html' : path.basename(sub);
  const filePath = path.join(encPublicDir, fileName);
  if (!fs.existsSync(filePath)) { res.writeHead(404, { 'content-type': 'text/plain; charset=utf-8' }); return res.end('찾을 수 없습니다.'); }
  res.writeHead(200, { 'content-type': mime[path.extname(filePath)] || 'application/octet-stream' });
  return fs.createReadStream(filePath).pipe(res);
}

// 로컬 전용 서버라도, 사용자가 방문한 다른 웹사이트가 브라우저를 통해
// 이 서버로 요청을 보낼 수 있습니다(CSRF·DNS 리바인딩). Host가 로컬 주소가
// 아니거나, 상태를 바꾸는 요청의 Origin이 이 서버 자신이 아니면 거부합니다.
function isAllowedRequest(req) {
  const requestHost = String(req.headers.host || '').toLowerCase();
  if (!deployMode && !/^(127\.0\.0\.1|localhost)(:\d+)?$/.test(requestHost)) return false;
  if (req.method === 'GET' || req.method === 'HEAD') return true;
  const fetchSite = req.headers['sec-fetch-site'];
  if (fetchSite && fetchSite !== 'same-origin' && fetchSite !== 'none') return false;
  const origin = req.headers.origin;
  if (origin && origin !== `http://${requestHost}` && origin !== `https://${requestHost}`) return false;
  return true;
}

function isAdminRequest(req) {
  if (!deployMode) return true;
  if (!adminPassword) return false;
  const supplied = String(req.headers['x-admin-password'] || '');
  const expected = Buffer.from(adminPassword);
  const actual = Buffer.from(supplied);
  return actual.length === expected.length && crypto.timingSafeEqual(actual, expected);
}

function requireAdmin(req, res) {
  if (isAdminRequest(req)) return true;
  sendJson(res, 401, { error: adminPassword ? '관리자 비밀번호가 필요합니다.' : '배포 환경에서는 ADMIN_PASSWORD를 설정해야 등록·수정·삭제할 수 있습니다.' });
  return false;
}

const server = http.createServer(async (req, res) => {
  try {
    if (!isAllowedRequest(req)) return sendJson(res, 403, { error: '이 화면에서 온 요청만 허용합니다.' });
    const url = new URL(req.url, 'http://127.0.0.1');
    if (url.pathname === '/healthz' && req.method === 'GET') return sendJson(res, 200, { ok: true });

    if (url.pathname === ENC_PREFIX || url.pathname.startsWith(ENC_PREFIX + '/')) return await handleEncryption(req, res, url);
    if (url.pathname === '/projects' || url.pathname.startsWith('/projects/')) return handleLocalProject(req, res, url);

    if (url.pathname === '/api/projects' && req.method === 'GET') {
      const projects = loadProjects().sort((a, b) => a.sortOrder - b.sortOrder);
      return sendJson(res, 200, { projects });
    }

    if (url.pathname === '/api/projects' && req.method === 'POST') {
      if (!requireAdmin(req, res)) return;
      const input = await readJson(req);
      const projects = loadProjects();
      const project = {
        ...cleanProject(input),
        id: projects.reduce((max, p) => Math.max(max, p.id || 0), 0) + 1,
        favorite: false,
        sortOrder: projects.length,
        useCount: 0,
        lastUsedAt: null,
        registeredAt: new Date().toISOString(),
      };
      projects.push(project);
      saveProjects(projects);
      return sendJson(res, 201, { project });
    }

    const match = url.pathname.match(/^\/api\/projects\/(\d+)(?:\/(favorite|used|move))?$/);
    if (match) {
      if (!requireAdmin(req, res)) return;
      const id = Number(match[1]);
      const action = match[2];
      const projects = loadProjects().sort((a, b) => a.sortOrder - b.sortOrder);
      const index = projects.findIndex((p) => p.id === id);
      if (index < 0) return sendJson(res, 404, { error: '프로젝트를 찾을 수 없습니다.' });

      if (req.method === 'PUT' && !action) {
        projects[index] = cleanProject(await readJson(req), projects[index]);
      } else if (req.method === 'DELETE' && !action) {
        projects.splice(index, 1);
      } else if (req.method === 'POST' && action === 'favorite') {
        projects[index].favorite = !projects[index].favorite;
      } else if (req.method === 'POST' && action === 'used') {
        projects[index].useCount = (projects[index].useCount || 0) + 1;
        projects[index].lastUsedAt = new Date().toISOString();
      } else if (req.method === 'POST' && action === 'move') {
        const { direction } = await readJson(req);
        const target = direction === 'up' ? index - 1 : index + 1;
        if (target >= 0 && target < projects.length) {
          [projects[index], projects[target]] = [projects[target], projects[index]];
        }
      } else {
        return sendJson(res, 405, { error: '지원하지 않는 요청입니다.' });
      }
      projects.forEach((p, i) => { p.sortOrder = i; });
      saveProjects(projects);
      return sendJson(res, 200, { projects });
    }

    if (req.method !== 'GET') return sendJson(res, 405, { error: '지원하지 않는 요청입니다.' });
    const fileName = url.pathname === '/' ? 'index.html' : url.pathname.slice(1);
    const filePath = path.join(publicDir, fileName);
    if (!(filePath === publicDir || filePath.startsWith(publicDir + path.sep)) || !fs.existsSync(filePath)) {
      res.writeHead(404, { 'content-type': 'text/plain; charset=utf-8' });
      return res.end('찾을 수 없습니다.');
    }
    res.writeHead(200, { 'content-type': mime[path.extname(filePath)] || 'application/octet-stream' });
    fs.createReadStream(filePath).pipe(res);
  } catch (error) {
    // 잘못된 비밀번호·변조된 암호문 같은 실행 오류는 서버를 종료시키지 않고
    // 화면에 오류로만 돌려줍니다.
    if (!res.headersSent && !res.destroyed) {
      const message = /unable to authenticate/i.test(error.message || '')
        ? '복호화에 실패했습니다. 비밀번호가 다르거나 암호문이 변조됐을 수 있습니다.'
        : (error.message || '요청을 처리하지 못했습니다.');
      sendJson(res, 400, { error: message });
    } else if (!res.destroyed) {
      res.end();
    }
  }
});

server.on('error', (error) => {
  if (error.code === 'EADDRINUSE') {
    console.error(`포트 ${port}을(를) 이미 사용 중입니다. 올라운드런이 이미 실행 중인지 확인하거나, 다른 포트로 실행하세요. 예: PORT=9000`);
  } else {
    console.error(`서버를 시작하지 못했습니다: ${error.message}`);
  }
  process.exit(1);
});

server.listen(port, host, () => {
  console.log(`올라운드런: http://${host}:${port}`);
  console.log('종료하려면 Ctrl+C를 누르세요.');
});
