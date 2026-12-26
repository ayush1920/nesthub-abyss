(() => {
  if (!window.NestHubHost || typeof window.NestHubHost.registerExtension !== 'function') return;

  window.NestHubHost.registerExtension('abyss', (host) => {
    const { apiFetch, showToast, formatBytes, renderQueue, createCustomSelect, copyWithFeedback, onViewChange } = host;

    let currentMeta = null;
    let selectedLabel = null;
    let selectedConns = '8';
    let connSelect = null;

    const byId = (id) => document.getElementById(id);

    function setStatus(msg, tone = '') {
      const s = byId('abyss-status');
      if (!s) return;
      s.textContent = msg || '';
      s.className = `abyss-meta${tone ? ` is-${tone}` : ''}`;
    }

    function renderResult() {
      const box = byId('abyss-result');
      const titleEl = byId('abyss-title');
      const qBox = byId('abyss-qualities');
      const fnInput = byId('abyss-filename');
      const cmdEl = byId('abyss-ytdlp-cmd');
      if (!box || !currentMeta) return;
      box.hidden = false;
      if (titleEl) titleEl.textContent = `${currentMeta.title} (${currentMeta.slug})`;
      if (fnInput) fnInput.value = currentMeta.title.endsWith('.mp4') ? currentMeta.title : `${currentMeta.title}.mp4`;
      if (cmdEl) cmdEl.textContent = `yt-dlp -f "${selectedLabel || 'best'}" "${currentMeta.player_url}"`;
      if (!qBox) return;
      qBox.textContent = '';
      (currentMeta.sources || []).forEach((src) => {
        const btn = document.createElement('button');
        btn.type = 'button';
        btn.setAttribute('role', 'radio');
        const active = src.label === selectedLabel;
        btn.setAttribute('aria-checked', String(active));
        btn.className = `abyss-qbtn${active ? ' active' : ''}`;
        btn.textContent = `${src.label} · ${formatBytes(src.size)} · ${src.segment_count} segs`;
        btn.addEventListener('click', () => {
          selectedLabel = src.label;
          renderResult();
        });
        qBox.appendChild(btn);
      });
    }

    async function doInspect() {
      const url = byId('abyss-url')?.value?.trim();
      if (!url) {
        setStatus('Paste an Abyss player URL or slug first.', 'err');
        return;
      }
      setStatus('Fetching and decrypting Abyss metadata...');
      try {
        const res = await apiFetch('/api/abyss/inspect', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ url })
        });
        const data = await res.json().catch(() => ({}));
        if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
        currentMeta = data;
        selectedLabel = (data.sources && data.sources[0]) ? data.sources[0].label : 'best';
        setStatus(`Ready · ${(data.sources || []).length} qualities · ${(data.domains || []).length} edge host(s).`, 'ok');
        renderResult();
      } catch (e) {
        currentMeta = null;
        const box = byId('abyss-result');
        if (box) box.hidden = true;
        setStatus(`Inspect failed: ${e.message || e}`, 'err');
      }
    }

    async function doQueue() {
      if (!currentMeta) return;
      const conns = Number(connSelect?.getValue ? connSelect.getValue() : selectedConns) || 8;
      const filename = byId('abyss-filename')?.value?.trim() || currentMeta.title;
      setStatus(`Queueing ${currentMeta.title} (${selectedLabel || 'best'})...`);
      try {
        const res = await apiFetch('/api/downloads', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            url: currentMeta.player_url,
            filename,
            mode: 'abyss',
            connections: conns,
            abyss: {
              slug: currentMeta.slug,
              quality: selectedLabel || 'best'
            }
          })
        });
        const data = await res.json().catch(() => ({}));
        if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
        setStatus(`Queued ${filename} (${selectedLabel || 'best'} · ${conns}x).`, 'ok');
        if (showToast) showToast(`Queued Abyss download: ${filename} (${selectedLabel || 'best'})`, 'ok');
        if (renderQueue) renderQueue();
      } catch (e) {
        setStatus(`Queue failed: ${e.message || e}`, 'err');
      }
    }

    function bind() {
      const connMount = byId('abyss-conn-mount');
      if (connMount && !connMount.dataset.bound && typeof createCustomSelect === 'function') {
        connMount.dataset.bound = '1';
        connSelect = createCustomSelect({
          ariaLabel: 'Abyss connections',
          value: selectedConns,
          options: [1, 2, 4, 8, 12, 16].map((n) => ({ value: String(n), label: `${n}x` })),
          onChange: (val) => { selectedConns = String(val || '8'); }
        });
        connMount.appendChild(connSelect.el);
      }
      const insp = byId('abyss-inspect-btn');
      const dl = byId('abyss-dl-btn');
      const inp = byId('abyss-url');
      const cp = byId('abyss-copy-cmd');
      if (insp && !insp.dataset.bound) {
        insp.dataset.bound = '1';
        insp.addEventListener('click', doInspect);
      }
      if (dl && !dl.dataset.bound) {
        dl.dataset.bound = '1';
        dl.addEventListener('click', doQueue);
      }
      if (inp && !inp.dataset.bound) {
        inp.dataset.bound = '1';
        inp.addEventListener('keydown', (e) => {
          if (e.key === 'Enter') doInspect();
        });
      }
      if (cp && !cp.dataset.bound) {
        cp.dataset.bound = '1';
        cp.addEventListener('click', () => {
          const cmd = byId('abyss-ytdlp-cmd')?.textContent || '';
          if (copyWithFeedback) copyWithFeedback(cmd, cp, 'yt-dlp command copied');
        });
      }
    }

    bind();
    if (typeof onViewChange === 'function') onViewChange('abyss', bind);
    return { onActivate: bind };
  });
})();
