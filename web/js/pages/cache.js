async function renderCache() {
    const el = document.getElementById('page-content');
    el.innerHTML = `
        <div class="page-header"><h1>${t('cache.title')}</h1>
            ${API.isAdmin() ? '<button class="btn btn-danger" onclick="flushAllCache()">' + t('cache.flushAll') + '</button>' : ''}
        </div>
        <div id="cache-content">${t('common.loading')}</div>`;
    try {
        const stats = await API.get('/api/cache/stats');
        document.getElementById('cache-content').innerHTML = `
        <div class="card-grid">
            <div class="stat-card"><div class="stat-label">${t('cache.positiveEntries')}</div><div class="stat-value accent">${(Number(stats.positive_entries) || 0).toLocaleString(i18n.lang)}</div></div>
            <div class="stat-card"><div class="stat-label">${t('cache.negativeEntries')}</div><div class="stat-value">${(Number(stats.negative_entries) || 0).toLocaleString(i18n.lang)}</div></div>
            <div class="stat-card"><div class="stat-label">${t('cache.hits')}</div><div class="stat-value success">${(Number(stats.hits) || 0).toLocaleString(i18n.lang)}</div></div>
            <div class="stat-card"><div class="stat-label">${t('cache.misses')}</div><div class="stat-value warning">${(Number(stats.misses) || 0).toLocaleString(i18n.lang)}</div></div>
            <div class="stat-card"><div class="stat-label">${t('cache.hitRate')}</div><div class="stat-value">${(Number(stats.hit_rate) || 0).toFixed(1)}%</div></div>
        </div>
        ${API.isAdmin() ? `<div class="card"><div class="card-header"><h3>${t('cache.flushZone')}</h3></div>
            <div class="filter-bar">
                <input type="text" id="flush-zone" placeholder="${t('cache.zonePlaceholder')}">
                <button class="btn btn-danger btn-sm" onclick="flushZoneCache()">${t('cache.flushZoneBtn')}</button>
            </div>
        </div>` : ''}`;
    } catch (err) {
        document.getElementById('cache-content').innerHTML = '<div class="error-msg">' + escHtml(err.message) + '</div>';
    }
}

async function flushAllCache() {
    if (!confirm(t('cache.flushConfirm'))) return;
    try {
        await API.del('/api/cache');
        showToast(t('cache.flushed'), 'success');
        renderCache();
    } catch (err) { showToast(err.message, 'error'); }
}

async function flushZoneCache() {
    const zone = document.getElementById('flush-zone').value.trim();
    if (!zone) return showToast(t('cache.enterZone'), 'error');
    try {
        await API.del('/api/cache/' + encodeURIComponent(zone));
        showToast(t('cache.zoneFlushed'), 'success');
        renderCache();
    } catch (err) { showToast(err.message, 'error'); }
}
