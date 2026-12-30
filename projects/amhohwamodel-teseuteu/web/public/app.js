const els = Object.fromEntries(['viewMode','search','model','modelInfo','text','keyMode','key','encryptBtn','decryptBtn','output'].map(id => [id, document.getElementById(id)]));
let models = [];
let lastResult = null;

function groupBy(items, keyFn) {
  const map = new Map();
  for (const item of items) {
    const key = keyFn(item);
    if (!map.has(key)) map.set(key, []);
    map.get(key).push(item);
  }
  return map;
}

function renderModels() {
  const q = els.search.value.trim().toLowerCase();
  let items = models.filter(m => !q || m.model.toLowerCase().includes(q));
  if (els.viewMode.value === 'deprecated') items = items.filter(m => m.deprecated);
  els.model.innerHTML = '';
  const groups = els.viewMode.value === 'deprecated'
    ? new Map([['폐기모델 모음', items]])
    : groupBy(items, m => m.generation);
  for (const [group, groupItems] of [...groups.entries()].sort()) {
    const optgroup = document.createElement('optgroup');
    optgroup.label = `${group} (${groupItems.length}개)`;
    for (const m of groupItems) {
      const option = document.createElement('option');
      option.value = m.model;
      option.textContent = `${m.model} — ${m.security}`;
      optgroup.appendChild(option);
    }
    els.model.appendChild(optgroup);
  }
  if (els.model.options.length) els.model.selectedIndex = 0;
  renderInfo();
}

function renderInfo() {
  const m = models.find(x => x.model === els.model.value);
  els.modelInfo.textContent = m
    ? `${m.generation} · ${m.type === 'hash' ? '해시(복호화 불가)' : '암호'} · ${m.security}${m.deprecated ? ' · 폐기모델' : ''}`
    : '선택 가능한 모델이 없습니다.';
}

async function postJson(url, body) {
  const res = await fetch(url, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body) });
  const data = await res.json();
  if (!res.ok) throw new Error(data.error || '실행 오류');
  return data;
}

function keyPayload() {
  return els.keyMode.value === 'keyHex' ? { keyHex: els.key.value.trim() } : { password: els.key.value };
}

els.encryptBtn.addEventListener('click', async () => {
  try {
    lastResult = await postJson('api/encrypt', { model: els.model.value, text: els.text.value, ...keyPayload() });
    els.output.textContent = JSON.stringify(lastResult, null, 2);
  } catch (e) { els.output.textContent = `오류: ${e.message}`; }
});

els.decryptBtn.addEventListener('click', async () => {
  try {
    if (!lastResult || !lastResult.ciphertextBase64) throw new Error('먼저 암호화를 실행하세요. 해시는 복호화할 수 없습니다.');
    const data = await postJson('api/decrypt', { result: lastResult, ...keyPayload() });
    els.output.textContent = JSON.stringify(data, null, 2);
  } catch (e) { els.output.textContent = `오류: ${e.message}`; }
});

els.viewMode.addEventListener('change', renderModels);
els.search.addEventListener('input', renderModels);
els.model.addEventListener('change', renderInfo);

fetch('api/models')
  .then(r => r.json())
  .then(data => { models = data.models; renderModels(); })
  .catch(e => { els.output.textContent = `모델 목록 오류: ${e.message}`; });
