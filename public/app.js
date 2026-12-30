const state = { projects: [] };
const $ = (id) => document.getElementById(id);
const statusLabel = { ready: '사용 가능', active: '진행 중', paused: '보류' };

async function api(path, options = {}, retry = true) {
  const adminPassword = sessionStorage.getItem('olraundeureon-admin-password') || '';
  const response = await fetch(path, {
    ...options,
    headers: { 'content-type': 'application/json', ...(adminPassword ? { 'x-admin-password': adminPassword } : {}), ...(options.headers || {}) },
  });
  const data = await response.json();
  if (response.status === 401 && retry) {
    const entered = prompt('관리자 비밀번호를 입력하세요.');
    if (entered) {
      sessionStorage.setItem('olraundeureon-admin-password', entered);
      return api(path, options, false);
    }
  }
  if (!response.ok) throw new Error(data.error || '요청에 실패했습니다.');
  return data;
}

function escapeHtml(value) {
  return String(value ?? '').replace(/[&<>"']/g, (c) => ({
    '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;',
  }[c]));
}

async function load() {
  const data = await api('/api/projects');
  state.projects = data.projects;
  render();
}

function visibleProjects() {
  const query = $('search').value.trim().toLowerCase();
  const category = $('categoryFilter').value;
  const status = $('statusFilter').value;
  let projects = state.projects.filter((p) =>
    (!query || `${p.name} ${p.category} ${p.description} ${p.slug}`.toLowerCase().includes(query)) &&
    (!category || p.category === category) &&
    (!status || p.status === status));
  const sort = $('sort').value;
  if (sort === 'favorite') projects.sort((a, b) => Number(b.favorite) - Number(a.favorite) || a.sortOrder - b.sortOrder);
  if (sort === 'recent') projects.sort((a, b) => String(b.lastUsedAt || '').localeCompare(String(a.lastUsedAt || '')));
  if (sort === 'name') projects.sort((a, b) => a.name.localeCompare(b.name, 'ko'));
  if (sort === 'menu') projects.sort((a, b) => a.sortOrder - b.sortOrder);
  return projects;
}

function render() {
  const categories = [...new Set(state.projects.map((p) => p.category))].sort();
  const current = $('categoryFilter').value;
  $('categoryFilter').innerHTML = '<option value="">모든 분류</option>' +
    categories.map((c) => `<option ${c === current ? 'selected' : ''}>${escapeHtml(c)}</option>`).join('');

  const projects = visibleProjects();
  $('empty').hidden = projects.length > 0;
  $('projects').innerHTML = projects.map((p) => `
    <article class="card">
      <div class="card-head">
        <span class="badge">${escapeHtml(p.category)}</span>
        <button type="button" data-action="favorite" data-id="${p.id}" aria-label="즐겨찾기">${p.favorite ? '★' : '☆'}</button>
      </div>
      <h2>${escapeHtml(p.name)}</h2>
      <p>${escapeHtml(p.description || '설명이 없습니다.')}</p>
      <p class="meta">${statusLabel[p.status] || p.status} · 사용 ${p.useCount || 0}회${p.lastUsedAt ? ` · 최근 ${new Date(p.lastUsedAt).toLocaleString('ko-KR')}` : ''}</p>
      <div class="actions">
        <button type="button" class="primary" data-action="open" data-id="${p.id}">열기</button>
        <button type="button" data-action="up" data-id="${p.id}">↑</button>
        <button type="button" data-action="down" data-id="${p.id}">↓</button>
        <button type="button" data-action="edit" data-id="${p.id}">수정</button>
        <button type="button" data-action="delete" data-id="${p.id}">제거</button>
      </div>
    </article>`).join('');
}

function openDialog(project = null) {
  $('dialogTitle').textContent = project ? '프로젝트 수정' : '프로젝트 등록';
  $('projectId').value = project?.id || '';
  $('name').value = project?.name || '';
  $('url').value = project?.url || '';
  $('slug').value = project?.slug || '';
  $('category').value = project?.category || '기타';
  $('status').value = project?.status || 'ready';
  $('description').value = project?.description || '';
  $('projectDialog').showModal();
}

async function refreshFrom(data) {
  if (data.projects) state.projects = data.projects;
  else await load();
  render();
}

$('addButton').addEventListener('click', () => openDialog());
$('cancelButton').addEventListener('click', () => $('projectDialog').close());
for (const id of ['search', 'categoryFilter', 'statusFilter', 'sort']) {
  $(id).addEventListener('input', render);
  $(id).addEventListener('change', render);
}

$('projectForm').addEventListener('submit', async (event) => {
  event.preventDefault();
  const id = $('projectId').value;
  const body = {
    name: $('name').value,
    url: $('url').value,
    slug: $('slug').value,
    category: $('category').value,
    status: $('status').value,
    description: $('description').value,
  };
  try {
    if (id) await refreshFrom(await api(`/api/projects/${id}`, { method: 'PUT', body: JSON.stringify(body) }));
    else { await api('/api/projects', { method: 'POST', body: JSON.stringify(body) }); await load(); }
    $('projectDialog').close();
    $('message').textContent = '저장했습니다.';
  } catch (error) {
    $('message').textContent = error.message;
  }
});

$('projects').addEventListener('click', async (event) => {
  const button = event.target.closest('button[data-action]');
  if (!button) return;
  const id = Number(button.dataset.id);
  const project = state.projects.find((p) => p.id === id);
  try {
    if (button.dataset.action === 'open') {
      if (!project.url) throw new Error('실행 링크가 없습니다. 수정에서 링크를 입력하세요.');
      await refreshFrom(await api(`/api/projects/${id}/used`, { method: 'POST', body: '{}' }));
      window.open(project.url, '_blank', 'noopener');
    } else if (button.dataset.action === 'favorite') {
      await refreshFrom(await api(`/api/projects/${id}/favorite`, { method: 'POST', body: '{}' }));
    } else if (button.dataset.action === 'up' || button.dataset.action === 'down') {
      await refreshFrom(await api(`/api/projects/${id}/move`, {
        method: 'POST', body: JSON.stringify({ direction: button.dataset.action }),
      }));
    } else if (button.dataset.action === 'edit') {
      openDialog(project);
    } else if (button.dataset.action === 'delete') {
      if (!confirm(`“${project.name}”을(를) 메뉴에서 제거할까요? 프로젝트 자체는 삭제되지 않습니다.`)) return;
      await refreshFrom(await api(`/api/projects/${id}`, { method: 'DELETE' }));
    }
  } catch (error) {
    $('message').textContent = error.message;
  }
});

load().catch((error) => { $('message').textContent = error.message; });
