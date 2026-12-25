(() => {
  'use strict';

  const token = document.body.dataset.token || '';
  const $ = (id) => document.getElementById(id);

  const VIEWS = {
    pack: {
      title: 'Pack',
      desc: 'Bundle .env files from a workspace into one encrypted archive.',
    },
    inspect: {
      title: 'Inspect',
      desc: 'List included files and variable names without extracting values.',
    },
    unpack: {
      title: 'Restore',
      desc: 'Compare a bundle against a workspace and apply changes.',
    },
    keygen: {
      title: 'Keys',
      desc: 'Create a key pair for encrypting bundles without a passphrase.',
    },
  };

  const state = {
    view: 'pack',
    authMode: { pack: 'passphrase', inspect: 'passphrase', unpack: 'passphrase' },
    lastRaw: '',
    picker: { target: '', onlyDirs: false, saveFile: false, cur: '', parent: '' },
  };

  const FOLDER_ICON =
    '<svg viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M3 7a2 2 0 0 1 2-2h4l2 2h8a2 2 0 0 1 2 2v8a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2Z"/></svg>';
  const FILE_ICON =
    '<svg viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8Z"/><path d="M14 2v6h6"/></svg>';

  function val(id) {
    return $(id).value.trim();
  }

  function setStatus(kind, text) {
    const badge = $('status-badge');
    badge.dataset.state = kind;
    $('status-text').textContent = text;
  }

  function el(tag, className, text) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }

  function formatBytes(bytes) {
    if (!bytes) return '0 B';
    const units = ['B', 'KB', 'MB', 'GB'];
    let i = 0;
    let n = bytes;
    while (n >= 1024 && i < units.length - 1) {
      n /= 1024;
      i += 1;
    }
    return `${n.toFixed(i === 0 ? 0 : 1)} ${units[i]}`;
  }

  function switchView(view) {
    if (!VIEWS[view]) return;
    state.view = view;
    $('view-title').textContent = VIEWS[view].title;
    $('view-desc').textContent = VIEWS[view].desc;
    document.querySelectorAll('.nav-item[data-view]').forEach((btn) => {
      btn.classList.toggle('active', btn.dataset.view === view);
    });
    document.querySelectorAll('.panel').forEach((panel) => {
      panel.classList.toggle('active', panel.id === `view-${view}`);
    });
    closeSidebar();
  }

  function openSidebar() {
    $('sidebar').classList.add('open');
    $('scrim').classList.add('open');
  }

  function closeSidebar() {
    $('sidebar').classList.remove('open');
    $('scrim').classList.remove('open');
  }

  function setOutputTab(tab) {
    document.querySelectorAll('.itab').forEach((b) => {
      b.classList.toggle('active', b.dataset.outTab === tab);
    });
    $('out-pretty').classList.toggle('hidden', tab !== 'pretty');
    $('out-raw').classList.toggle('hidden', tab !== 'raw');
  }

  function renderKV(label, value, copyable) {
    const box = el('div', 'kv-box');
    const head = el('div', 'kv-label', label);
    if (copyable && value) {
      const btn = el('button', 'btn ghost btn-sm', 'Copy');
      btn.type = 'button';
      btn.onclick = () => copyText(value, btn);
      head.appendChild(btn);
    }
    box.appendChild(head);
    box.appendChild(el('div', 'kv-value', value || '—'));
    return box;
  }

  function renderStats(items) {
    const grid = el('div', 'stat-grid');
    items.forEach(([label, value]) => {
      const s = el('div', 'stat');
      s.appendChild(el('div', 'stat-label', label));
      s.appendChild(el('div', 'stat-value', value));
      grid.appendChild(s);
    });
    return grid;
  }

  function renderPathGroup(title, paths) {
    if (!paths || !paths.length) return null;
    const wrap = el('div', 'entry-list');
    wrap.appendChild(el('div', 'group-title', `${title} (${paths.length})`));
    paths.forEach((p) => {
      const card = el('div', 'entry-card');
      card.appendChild(el('div', 'entry-path', p));
      wrap.appendChild(card);
    });
    return wrap;
  }

  function renderPackResult(data) {
    const frag = document.createDocumentFragment();
    frag.appendChild(el('div', 'alert ok', 'Bundle created successfully.'));
    const modeLabel = data.mode === 'hybrid_pq' ? 'Recipient key' : 'Passphrase';
    frag.appendChild(renderStats([
      ['Files', data.count ?? 0],
      ['Size', formatBytes(data.bytes || 0)],
      ['Skipped', data.skipped_count ?? 0],
      ['Mode', modeLabel],
    ]));
    frag.appendChild(renderKV('Output path', data.output, true));
    return frag;
  }

  function renderInspectResult(data) {
    const frag = document.createDocumentFragment();
    const m = data.manifest || {};
    const files = m.files || [];
    const totalKeys = files.reduce((acc, f) => acc + (f.key_count || 0), 0);
    frag.appendChild(renderStats([
      ['Files', files.length],
      ['Variables', totalKeys],
      ['Source OS', m.source_os || '—'],
      ['Schema', m.schema || '—'],
    ]));
    if (m.created_at) {
      const d = new Date(m.created_at);
      frag.appendChild(renderKV('Created', Number.isNaN(d.getTime()) ? m.created_at : d.toLocaleString()));
    }
    const list = el('div', 'entry-list');
    files.forEach((f) => {
      const card = el('div', 'entry-card');
      const top = el('div', 'entry-top');
      top.appendChild(el('div', 'entry-path', f.rel_path));
      top.appendChild(el('span', 'pill unchanged', `${f.key_count || 0} keys`));
      card.appendChild(top);
      const meta = [formatBytes(f.size || 0), f.git_remote].filter(Boolean).join(' · ');
      card.appendChild(el('div', 'entry-meta', meta));
      if (f.keys && f.keys.length) {
        const chips = el('div', 'chip-row');
        f.keys.forEach((k) => chips.appendChild(el('span', 'chip', k)));
        card.appendChild(chips);
      }
      list.appendChild(card);
    });
    frag.appendChild(list);
    return frag;
  }

  function renderKeyChips(kd) {
    if (!kd) return null;
    const chips = el('div', 'chip-row');
    (kd.added || []).forEach((k) => chips.appendChild(el('span', 'chip add', `+ ${k}`)));
    (kd.changed || []).forEach((k) => chips.appendChild(el('span', 'chip chg', `~ ${k}`)));
    (kd.removed || []).forEach((k) => chips.appendChild(el('span', 'chip rem', `- ${k}`)));
    return chips.childElementCount ? chips : null;
  }

  function renderDiffResult(data) {
    const frag = document.createDocumentFragment();
    const items = data.items || [];
    const counts = { new: 0, conflict: 0, unchanged: 0, missing_repo: 0 };
    items.forEach((it) => { counts[it.status] = (counts[it.status] || 0) + 1; });
    frag.appendChild(renderStats([
      ['New', counts.new],
      ['Changed', counts.conflict],
      ['Unchanged', counts.unchanged],
      ['Missing repo', counts.missing_repo],
    ]));
    const list = el('div', 'entry-list');
    items.forEach((it) => {
      const card = el('div', 'entry-card');
      const top = el('div', 'entry-top');
      top.appendChild(el('div', 'entry-path', it.rel_path));
      const label = it.status === 'missing_repo' ? 'Missing repo' : it.status;
      top.appendChild(el('span', `pill ${it.status}`, label));
      card.appendChild(top);
      if (it.target_path) card.appendChild(el('div', 'entry-meta', it.target_path));
      const chips = renderKeyChips(it.key_diff);
      if (chips) card.appendChild(chips);
      list.appendChild(card);
    });
    frag.appendChild(list);
    return frag;
  }

  function renderUnpackResult(data) {
    const frag = document.createDocumentFragment();
    const rep = data.report || {};
    frag.appendChild(el('div', 'alert ok', 'Restore completed.'));
    frag.appendChild(renderStats([
      ['Written', (rep.written || []).length],
      ['Unchanged', (rep.unchanged || []).length],
      ['Skipped', (rep.skipped || []).length],
      ['Backed up', (rep.backed_up || []).length],
    ]));
    if (data.staged_bundle) frag.appendChild(renderKV('Pending bundle', data.staged_bundle, true));
    [['Written', rep.written], ['Backed up', rep.backed_up], ['Skipped', rep.skipped], ['Unchanged', rep.unchanged]]
      .forEach(([title, paths]) => {
        const grp = renderPathGroup(title, paths);
        if (grp) frag.appendChild(grp);
      });
    return frag;
  }

  function renderKeygenResult(data) {
    const frag = document.createDocumentFragment();
    frag.appendChild(el('div', 'alert ok', 'Key pair created.'));
    frag.appendChild(renderKV('Private key', data.identity_path, true));
    frag.appendChild(renderKV('Public key file', data.recipient_path, true));
    frag.appendChild(renderKV('Recipient key', data.recipient, true));
    return frag;
  }

  function showResult(kind, data) {
    state.lastRaw = JSON.stringify(data, null, 2);
    $('out-raw').textContent = state.lastRaw;
    const container = $('out-pretty');
    container.innerHTML = '';

    if (!data || data.ok === false) {
      setStatus('error', 'Error');
      container.appendChild(el('div', 'alert error', (data && data.error) || 'Request failed.'));
      return;
    }

    setStatus('ok', 'Done');
    const renderers = {
      pack: renderPackResult,
      inspect: renderInspectResult,
      diff: renderDiffResult,
      unpack: renderUnpackResult,
      keygen: renderKeygenResult,
      shutdown: () => el('div', 'alert ok', 'Server stopped. You can close this tab.'),
    };
    const fn = renderers[kind];
    if (fn) container.appendChild(fn(data));
    else container.appendChild(el('pre', 'out-raw', state.lastRaw));
  }

  async function api(path, body) {
    const res = await fetch(path, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Spore-Token': token },
      body: JSON.stringify(body),
    });
    return res.json();
  }

  async function runAction(kind, path, body, btn) {
    setStatus('working', 'Working...');
    if (btn) btn.disabled = true;
    try {
      const data = await api(path, body);
      showResult(kind, data);
    } catch (err) {
      showResult(kind, { ok: false, error: err && err.message ? err.message : 'Network error' });
    } finally {
      if (btn) btn.disabled = false;
    }
  }

  async function copyText(text, btn) {
    try {
      await navigator.clipboard.writeText(text);
      const prev = btn.textContent;
      btn.textContent = 'Copied';
      setTimeout(() => { btn.textContent = prev; }, 1200);
    } catch {
      btn.textContent = 'Failed';
    }
  }

  async function openPicker(targetId, onlyDirs, saveFile) {
    state.picker.target = targetId;
    state.picker.onlyDirs = onlyDirs;
    state.picker.saveFile = Boolean(saveFile);
    const title = saveFile ? 'Select output folder' : onlyDirs ? 'Select folder' : 'Select file';
    $('pk-title').textContent = title;
    $('pk-select').classList.toggle('hidden', !onlyDirs);
    $('picker').classList.add('open');
    await loadDir(val(targetId), true);
  }

  function joinSavePath(dir, currentVal) {
    const sep = dir.includes('\\') ? '\\' : '/';
    const cleaned = currentVal.trim();
    const parts = cleaned ? cleaned.split(/[\\/]+/) : [];
    const last = parts.length ? parts[parts.length - 1] : '';
    const name = last || 'dev.spore';
    const base = dir.endsWith(sep) ? dir.slice(0, -1) : dir;
    return `${base}${sep}${name}`;
  }

  function closePicker() {
    $('picker').classList.remove('open');
  }

  async function loadDir(p, allowFallback) {
    try {
      const d = await api('/api/browse', { path: p, only_dirs: state.picker.onlyDirs });
      if (!d.ok) {
        if (allowFallback && p) {
          await loadDir('', false);
          return;
        }
        showResult('error', d);
        closePicker();
        return;
      }
      state.picker.cur = d.path;
      state.picker.parent = d.parent || '';
      $('pk-path').value = d.path;
      $('pk-up').disabled = !state.picker.parent;
      const list = $('pk-list');
      list.innerHTML = '';
      const entries = d.entries || [];
      if (!entries.length) {
        list.appendChild(el('div', 'empty-state', 'Empty folder'));
        return;
      }
      entries.forEach((e) => {
        const row = document.createElement('button');
        row.type = 'button';
        row.className = `picker-item${e.is_dir ? ' dir' : ''}`;
        row.innerHTML = e.is_dir ? FOLDER_ICON : FILE_ICON;
        row.appendChild(el('span', '', e.name));
        row.onclick = () => {
          if (e.is_dir) loadDir(e.path);
          else {
            $(state.picker.target).value = e.path;
            closePicker();
          }
        };
        list.appendChild(row);
      });
    } catch {
      closePicker();
    }
  }

  const THEME_KEY = 'spore-theme';

  function applyTheme(theme) {
    const next = theme === 'light' ? 'light' : 'dark';
    document.documentElement.setAttribute('data-theme', next);
    const isLight = next === 'light';
    $('theme-icon-sun').classList.toggle('hidden', isLight);
    $('theme-icon-moon').classList.toggle('hidden', !isLight);
    $('theme-label').textContent = isLight ? 'Dark theme' : 'Light theme';
  }

  function initTheme() {
    let saved = '';
    try {
      saved = localStorage.getItem(THEME_KEY) || '';
    } catch {
      saved = '';
    }
    if (saved === 'light' || saved === 'dark') {
      applyTheme(saved);
      return;
    }
    const prefersLight = window.matchMedia &&
      window.matchMedia('(prefers-color-scheme: light)').matches;
    applyTheme(prefersLight ? 'light' : 'dark');
  }

  function toggleTheme() {
    const current = document.documentElement.getAttribute('data-theme') || 'dark';
    const next = current === 'light' ? 'dark' : 'light';
    applyTheme(next);
    try {
      localStorage.setItem(THEME_KEY, next);
    } catch {
      // Ignore storage errors in restricted browsing contexts.
    }
  }

  function bindEvents() {
    $('btn-theme').addEventListener('click', toggleTheme);
    document.querySelectorAll('.nav-item[data-view]').forEach((btn) => {
      btn.addEventListener('click', () => switchView(btn.dataset.view));
    });
    $('menu-btn').addEventListener('click', openSidebar);
    $('sidebar-close').addEventListener('click', closeSidebar);
    $('scrim').addEventListener('click', closeSidebar);

    document.querySelectorAll('.itab').forEach((btn) => {
      btn.addEventListener('click', () => setOutputTab(btn.dataset.outTab));
    });

    document.querySelectorAll('[data-toggle-group]').forEach((group) => {
      const name = group.dataset.toggleGroup;
      const viewKey = name.split('-')[0];
      group.querySelectorAll('.seg').forEach((seg) => {
        seg.addEventListener('click', () => {
          const mode = seg.dataset.mode;
          state.authMode[viewKey] = mode;
          group.querySelectorAll('.seg').forEach((s) => s.classList.toggle('active', s === seg));
          document.querySelectorAll(`[data-auth-panel="${name}"]`).forEach((p) => {
            p.classList.toggle('hidden', p.dataset.mode !== mode);
          });
        });
      });
    });

    document.querySelectorAll('[data-reveal]').forEach((btn) => {
      btn.addEventListener('click', () => {
        const input = $(btn.dataset.reveal);
        const hidden = input.type === 'password';
        input.type = hidden ? 'text' : 'password';
        btn.textContent = hidden ? 'Hide' : 'Show';
      });
    });

    document.querySelectorAll('[data-browse]').forEach((btn) => {
      btn.addEventListener('click', () => {
        openPicker(btn.dataset.browse, btn.dataset.dirs === 'true', btn.dataset.save === 'true');
      });
    });

    $('u_miss').addEventListener('change', () => {
      $('stage-group').classList.toggle('hidden', $('u_miss').value !== 'stage');
    });

    $('btn-copy-out').addEventListener('click', () => {
      if (state.lastRaw) copyText(state.lastRaw, $('btn-copy-out'));
    });

    $('btn-clear-out').addEventListener('click', () => {
      state.lastRaw = '';
      $('out-raw').textContent = '{}';
      $('out-pretty').innerHTML =
        '<div class="empty-state"><p class="empty-title">No output yet</p><p class="empty-sub">Run an action to see results here.</p></div>';
      setStatus('idle', 'Idle');
    });

    $('pk-close').addEventListener('click', closePicker);
    $('pk-cancel').addEventListener('click', closePicker);
    $('pk-up').addEventListener('click', () => {
      if (state.picker.parent) loadDir(state.picker.parent);
    });
    $('pk-go').addEventListener('click', () => loadDir(val('pk-path')));
    $('pk-path').addEventListener('keydown', (e) => {
      if (e.key === 'Enter') {
        e.preventDefault();
        loadDir(val('pk-path'));
      }
    });
    $('pk-select').addEventListener('click', () => {
      const target = $(state.picker.target);
      target.value = state.picker.saveFile
        ? joinSavePath(state.picker.cur, target.value)
        : state.picker.cur;
      closePicker();
    });
    $('picker').addEventListener('click', (e) => {
      if (e.target === $('picker')) closePicker();
    });
    document.addEventListener('keydown', (e) => {
      if (e.key === 'Escape' && $('picker').classList.contains('open')) closePicker();
    });

    $('form-pack').addEventListener('submit', (e) => {
      e.preventDefault();
      const useRec = state.authMode.pack === 'recipient';
      runAction('pack', '/api/pack', {
        source_dir: val('p_src'),
        output_path: val('p_out'),
        passphrase: useRec ? '' : val('p_pass'),
        recipient: useRec ? val('p_rec') : '',
        include_templates: $('p_tpl').checked,
      }, $('btn-pack'));
    });

    $('form-inspect').addEventListener('submit', (e) => {
      e.preventDefault();
      const useId = state.authMode.inspect === 'identity';
      runAction('inspect', '/api/inspect', {
        bundle_path: val('i_bundle'),
        passphrase: useId ? '' : val('i_pass'),
        identity_path: useId ? val('i_id') : '',
      }, $('btn-inspect'));
    });

    $('btn-diff').addEventListener('click', () => {
      const useId = state.authMode.unpack === 'identity';
      runAction('diff', '/api/diff', {
        bundle_path: val('u_bundle'),
        dest_dir: val('u_dest'),
        passphrase: useId ? '' : val('u_pass'),
        identity_path: useId ? val('u_id') : '',
        show_keys: $('u_keys').checked,
      }, $('btn-diff'));
    });

    $('form-unpack').addEventListener('submit', (e) => {
      e.preventDefault();
      const useId = state.authMode.unpack === 'identity';
      runAction('unpack', '/api/unpack', {
        bundle_path: val('u_bundle'),
        dest_dir: val('u_dest'),
        passphrase: useId ? '' : val('u_pass'),
        identity_path: useId ? val('u_id') : '',
        on_conflict: val('u_conf'),
        missing_repo: val('u_miss'),
        stage_out: val('u_stage'),
        dry_run: false,
      }, $('btn-unpack'));
    });

    $('form-keygen').addEventListener('submit', (e) => {
      e.preventDefault();
      runAction('keygen', '/api/keygen', {
        output_path: val('k_out'),
        force: $('k_force').checked,
      }, $('btn-keygen'));
    });

    $('btn-quit').addEventListener('click', () => {
      runAction('shutdown', '/api/shutdown', {}, $('btn-quit'));
    });
  }

  initTheme();
  bindEvents();
})();
