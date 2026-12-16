async function renderBlocklist() {
    const el = document.getElementById('page-content');
    el.innerHTML = '<div class="page-header"><h1>' + t('bl.title') + '</h1></div><div id="bl-content">' + t('common.loading') + '</div>';
    try {
        const [config, stats, categories] = await Promise.all([
            API.get('/api/blocklist/config'),
            API.get('/api/blocklist/stats'),
            API.get('/api/blocklist/categories').catch(() => ({})),
        ]);

        const lists = config.lists || [];
        const activeLists = lists.filter(l => l.enabled);
        const totalDomains = lists.reduce((s, l) => s + (l.domain_count || 0), 0);

        let html = `
        <div class="card"><div class="card-header"><h3>${t('bl.adBlocker')}</h3></div>
            <p class="text-sm text-muted mb-1">${t('bl.desc')}</p>
            <div class="toggle-group">
                <label class="toggle-switch">
                    <input type="checkbox" id="bl-toggle" ${config.enabled ? 'checked' : ''} onchange="toggleBlocklist(this.checked)">
                    <span class="toggle-slider"></span>
                </label>
                <span id="bl-status" class="toggle-status ${config.enabled ? 'on' : 'off'}">${config.enabled ? t('bl.enabled') : t('bl.disabled')}</span>
            </div>
            <div class="form-group mt-2" style="margin-bottom:0">
                <label>${t('bl.blockPageIP')}</label>
                <p class="text-sm text-muted mb-1">${t('bl.blockPageIPDesc')}</p>
                <div class="flex items-center gap-1 flex-wrap">
                    <input type="text" id="bl-page-ip" value="${escHtml(config.block_page_ip || '')}" placeholder="${t('bl.blockPageIPPlaceholder')}" style="max-width:300px">
                    <button class="btn btn-outline btn-sm" onclick="saveBlockPageIP()">${t('common.save')}</button>
                </div>
            </div>
            <div class="form-group mt-2" style="margin-bottom:0">
                <label>${t('bl.updateInterval')}</label>
                <div class="flex items-center gap-1 flex-wrap">
                    <select id="bl-interval" style="max-width:300px">
                        ${['6h','12h','24h','48h','168h'].map(v => `<option value="${v}" ${(config.update_interval || '24h') === v ? 'selected' : ''}>${t('bl.interval.' + v)}</option>`).join('')}
                    </select>
                    <button class="btn btn-outline btn-sm" onclick="saveBlocklistInterval()">${t('common.save')}</button>
                </div>
            </div>
        </div>

        <div class="card-grid">
            <div class="stat-card"><div class="stat-label">${t('bl.totalBlocked')}</div><div class="stat-value danger">${(stats.total_blocked || 0).toLocaleString(i18n.lang)}</div></div>
            <div class="stat-card"><div class="stat-label">${t('bl.totalDomains')}</div><div class="stat-value">${totalDomains.toLocaleString(i18n.lang)}</div></div>
            <div class="stat-card"><div class="stat-label">${t('bl.activeLists')}</div><div class="stat-value accent">${activeLists.length}</div></div>
        </div>`;

        // Top blocked domains
        if (stats.top_blocked && stats.top_blocked.length > 0) {
            html += `<div class="card"><div class="card-header"><h3>${t('bl.topBlocked')}</h3></div>`;
            html += renderTable(
                [
                    {label: t('bl.domain'), key: 'domain'},
                    {label: t('bl.count'), render: r => (Number(r.count) || 0).toLocaleString(i18n.lang)},
                ],
                stats.top_blocked
            );
            html += '</div>';
        } else {
            html += `<div class="card"><div class="card-header"><h3>${t('bl.topBlocked')}</h3></div><p class="text-muted">${t('bl.noTopBlocked')}</p></div>`;
        }

        // Categories
        if (categories && Object.keys(categories).length > 0) {
            html += `<div class="card"><div class="card-header"><h3>${t('bl.categories')}</h3></div>
                <div class="card-grid" style="margin-top:0.5rem">`;
            for (const [cat, count] of Object.entries(categories)) {
                html += `<div class="stat-card"><div class="stat-label">${escHtml(cat)}</div><div class="stat-value">${(Number(count) || 0).toLocaleString(i18n.lang)}</div></div>`;
            }
            html += '</div></div>';
        }

        // Blocklists table
        html += `<div class="card"><div class="card-header"><h3>${t('bl.lists')}</h3>
            <div class="btn-group">
                <button class="btn btn-primary btn-sm" onclick="showAddBlocklist()">${t('bl.addList')}</button>
                <button class="btn btn-outline btn-sm" onclick="updateAllBlocklists()">${t('bl.updateAll')}</button>
            </div>
        </div>`;

        if (lists.length > 0) {
            html += renderTable(
                [
                    {label: t('bl.listName'), key: 'name'},
                    {label: t('bl.listUrl'), render: r => `<span class="word-break text-sm">${escHtml(r.url)}</span>`},
                    {label: t('bl.domainCount'), render: r => (r.domain_count || 0).toLocaleString(i18n.lang)},
                    {label: t('common.status'), render: r => {
                        if (r.error) return `<span class="badge badge-danger" title="${escHtml(r.error)}">${t('bl.errorBadge')}</span>`;
                        return r.enabled ? `<span class="badge badge-success">${t('common.enabled')}</span>` : `<span class="badge">${t('common.disabled')}</span>`;
                    }},
                    {label: t('bl.lastUpdated'), render: r => r.last_updated ? new Date(r.last_updated).toLocaleString(i18n.lang) : '-'},
                    {label: t('common.actions'), render: r => `
                        <div class="btn-group">
                            <button class="btn btn-outline btn-sm" onclick="toggleBlocklistItem(${jsArg(r.id)}, ${!r.enabled})">${r.enabled ? t('common.disable') : t('common.enable')}</button>
                            <button class="btn btn-outline btn-sm" onclick="updateBlocklistItem(${jsArg(r.id)})">${t('common.refresh')}</button>
                            <button class="btn btn-danger btn-sm" onclick="deleteBlocklistItem(${jsArg(r.id)})">${t('common.delete')}</button>
                        </div>`},
                ],
                lists
            );
        } else {
            html += '<div class="empty-state"><p>' + t('bl.noLists') + '</p></div>';
        }
        html += '</div>';

        // Whitelist
        html += `<div class="card"><div class="card-header"><h3>${t('bl.whitelist')}</h3></div>
            <p class="text-sm text-muted mb-1">${t('bl.whitelistDesc')}</p>
            <textarea id="bl-whitelist" rows="5" class="form-control" placeholder="${t('bl.whitelistPlaceholder')}">${escHtml((config.whitelist || []).join('\n'))}</textarea>
            <button class="btn btn-primary mt-1" onclick="saveWhitelist()">${t('common.save')}</button>
        </div>`;

        document.getElementById('bl-content').innerHTML = html;
    } catch (err) {
        document.getElementById('bl-content').innerHTML = '<div class="error-msg">' + escHtml(err.message) + '</div>';
    }
}

async function saveBlockPageIP() {
    const ip = document.getElementById('bl-page-ip').value.trim();
    try {
        await API.put('/api/blocklist/config', { block_page_ip: ip });
        showToast(t('bl.blockPageIPSaved'), 'success');
    } catch (err) { showToast(err.message, 'error'); }
}

async function saveBlocklistInterval() {
    const v = document.getElementById('bl-interval').value;
    try {
        await API.put('/api/blocklist/config', { update_interval: v });
        showToast(t('common.saved'), 'success');
    } catch (err) { showToast(err.message, 'error'); }
}

async function toggleBlocklist(enabled) {
    try {
        await API.put('/api/blocklist/config', { enabled });
        const statusEl = document.getElementById('bl-status');
        if (statusEl) {
            statusEl.textContent = enabled ? t('bl.enabled') : t('bl.disabled');
            statusEl.className = 'toggle-status ' + (enabled ? 'on' : 'off');
        }
        showToast(enabled ? t('bl.enabled') : t('bl.disabled'), 'success');
    } catch (err) {
        showToast(err.message, 'error');
        const toggle = document.getElementById('bl-toggle');
        if (toggle) toggle.checked = !enabled;
    }
}

function showAddBlocklist() {
    openModal(t('bl.addListTitle'), `
        <form id="add-bl-form">
            <div class="form-group"><label>${t('bl.addListName')}</label>
                <input type="text" id="bl-new-name" placeholder="${t('bl.addListName')}" required></div>
            <div class="form-group"><label>${t('bl.addListUrl')}</label>
                <input type="text" id="bl-new-url" placeholder="${t('bl.addListUrlPlaceholder')}" required></div>
            <button type="submit" class="btn btn-primary">${t('common.save')}</button>
        </form>
    `);
    document.getElementById('add-bl-form').addEventListener('submit', async (e) => {
        e.preventDefault();
        try {
            await API.post('/api/blocklist/lists', {
                name: document.getElementById('bl-new-name').value,
                url: document.getElementById('bl-new-url').value,
                enabled: true,
            });
            closeModal();
            showToast(t('bl.listAdded'), 'success');
            renderBlocklist();
        } catch (err) { showToast(err.message, 'error'); }
    });
}

async function toggleBlocklistItem(id, enabled) {
    try {
        await API.put('/api/blocklist/lists/' + encodeURIComponent(id), { enabled });
        showToast(t('bl.listUpdated'), 'success');
        renderBlocklist();
    } catch (err) { showToast(err.message, 'error'); }
}

async function updateBlocklistItem(id) {
    try {
        showToast(t('common.loading'), 'info');
        await API.request('POST', '/api/blocklist/lists/' + encodeURIComponent(id) + '/update', null, { timeout: 300000 });
        showToast(t('bl.listUpdated'), 'success');
        renderBlocklist();
    } catch (err) { showToast(err.message, 'error'); }
}

async function deleteBlocklistItem(id) {
    if (!confirm(t('bl.deleteConfirm'))) return;
    try {
        await API.delete('/api/blocklist/lists/' + encodeURIComponent(id));
        showToast(t('bl.listDeleted'), 'success');
        renderBlocklist();
    } catch (err) { showToast(err.message, 'error'); }
}

async function updateAllBlocklists() {
    try {
        showToast(t('common.loading'), 'info');
        await API.request('POST', '/api/blocklist/update', null, { timeout: 600000 });
        showToast(t('bl.allUpdated'), 'success');
        renderBlocklist();
    } catch (err) { showToast(err.message, 'error'); }
}

async function saveWhitelist() {
    const text = document.getElementById('bl-whitelist').value;
    const domains = text.split('\n').map(d => d.trim()).filter(d => d);
    try {
        await API.put('/api/blocklist/whitelist', { domains });
        showToast(t('bl.whitelistSaved'), 'success');
    } catch (err) { showToast(err.message, 'error'); }
}

