async function renderCluster() {
    const el = document.getElementById('page-content');
    el.innerHTML = '<div class="page-header"><h1>' + t('cluster.title') + '</h1></div><div id="cluster-content">' + t('common.loading') + '</div>';
    try {
        const data = await API.get('/api/cluster/config');
        const config = data.config;
        const isActive = data.active;
        const runtimeRole = data.runtime_role || config.role || 'standalone';

        let html = `<div class="card-grid">
            <div class="stat-card"><div class="stat-label">${t('cluster.currentRole')}</div>
                <div class="stat-value">${escHtml(t('cluster.' + runtimeRole) || runtimeRole)}</div></div>
            <div class="stat-card"><div class="stat-label">${t('cluster.nodeId')}</div>
                <div class="stat-value text-sm">${escHtml(data.runtime_node_id || config.node_id || '-')}</div></div>
            <div class="stat-card"><div class="stat-label">${t('common.status')}</div>
                <div class="stat-value ${isActive ? 'success' : 'warning'}">${isActive ? t('common.active') : t('common.inactive')}</div></div>
        </div>`;

        if (runtimeRole === 'master' && data.slaves) {
            html += '<div class="card"><div class="card-header"><h3>' + t('cluster.connectedSlaves') + '</h3></div>';
            if (!data.slaves || data.slaves.length === 0) {
                html += '<div class="empty-state"><p>' + t('cluster.noSlaves') + '</p></div>';
            } else {
                html += renderTable(
                    [{label: t('cluster.nodeId'), key:'node_id'}, {label: t('cluster.url'), key:'url'},
                     {label: t('cluster.lastSeen'), render: r => escHtml(new Date(r.last_seen).toLocaleString(i18n.lang))}],
                    data.slaves
                );
            }
            html += '</div>';
        }

        if (runtimeRole === 'slave') {
            html += `<div class="card"><div class="card-header"><h3>${t('cluster.slaveInfo')}</h3></div>
                <div><strong>${t('cluster.masterURL')}</strong> <code>${escHtml(data.master_url || '-')}</code></div>
                <div class="mt-1"><strong>${t('cluster.syncInterval')}</strong> ${escHtml(data.sync_interval || '-')}</div>
                <div class="mt-1"><strong>${t('cluster.syncStatus')}</strong> ${escHtml(data.sync_status || '-')}</div>
                ${data.last_sync ? `<div class="mt-1"><strong>${t('cluster.lastSync')}</strong> ${escHtml(new Date(data.last_sync).toLocaleString(i18n.lang))}</div>` : ''}
                <p class="text-sm text-muted mt-1">${t('cluster.slaveReadOnly')}</p>
            </div>`;
        }

        html += `<div class="card"><div class="card-header"><h3>${t('cluster.configuration')}</h3></div>
            <form id="cluster-form">
                <div class="form-row">
                    <div class="form-group"><label>${t('cluster.role')}</label>
                        <select id="cf-role" onchange="toggleClusterFields()">
                            <option value="standalone" ${config.role==='standalone'?'selected':''}>${t('cluster.standalone')}</option>
                            <option value="master" ${config.role==='master'?'selected':''}>${t('cluster.master')}</option>
                            <option value="slave" ${config.role==='slave'?'selected':''}>${t('cluster.slave')}</option>
                        </select>
                    </div>
                    <div class="form-group"><label>${t('cluster.nodeIdLabel')}</label>
                        <input type="text" id="cf-node-id" value="${escHtml(config.node_id || '')}" placeholder="${t('cluster.nodeIdPlaceholder')}">
                    </div>
                </div>
                <div id="cluster-fields" style="display:none">
                    <div class="form-group"><label>${t('cluster.syncKey')}</label>
                        <input type="password" id="cf-sync-key" value="${escHtml(config.sync_key || '')}" autocomplete="new-password" placeholder="${t('cluster.syncKeyPlaceholder')}">
                    </div>
                    <div class="form-row">
                        <div class="form-group" id="cf-master-url-group" style="display:none"><label>${t('cluster.masterURLLabel')}</label>
                            <input type="text" id="cf-master-url" value="${escHtml(config.master_url || '')}" placeholder="http://master-ip:8080">
                        </div>
                        <div class="form-group" id="cf-advertise-group" style="display:none"><label>${t('cluster.advertiseURL')}</label>
                            <input type="text" id="cf-advertise-url" value="${escHtml(config.advertise_url || '')}" placeholder="http://this-node:8080">
                        </div>
                        <div class="form-group"><label>${t('cluster.syncIntervalLabel')}</label>
                            <input type="text" id="cf-sync-interval" value="${escHtml(config.sync_interval || '30s')}" placeholder="30s">
                        </div>
                    </div>
                </div>
                <button type="submit" class="btn btn-primary" style="margin-top:1rem">${t('cluster.saveApply')}</button>
            </form>
        </div>`;

        document.getElementById('cluster-content').innerHTML = html;
        toggleClusterFields();

        document.getElementById('cluster-form').addEventListener('submit', async (e) => {
            e.preventDefault();
            try {
                const result = await API.put('/api/cluster/config', {
                    role: document.getElementById('cf-role').value,
                    node_id: document.getElementById('cf-node-id').value,
                    sync_key: document.getElementById('cf-sync-key').value,
                    master_url: document.getElementById('cf-master-url').value,
                    advertise_url: document.getElementById('cf-advertise-url').value,
                    sync_interval: document.getElementById('cf-sync-interval').value,
                });
                showToast(result.message || t('cluster.saved'), 'success');
                setTimeout(() => renderCluster(), 500);
            } catch (err) { showToast(err.message, 'error'); }
        });
    } catch (err) {
        document.getElementById('cluster-content').innerHTML = '<div class="error-msg">' + escHtml(err.message) + '</div>';
    }
}

function toggleClusterFields() {
    const role = document.getElementById('cf-role').value;
    const fields = document.getElementById('cluster-fields');
    const masterUrlGroup = document.getElementById('cf-master-url-group');
    if (role === 'standalone') {
        fields.style.display = 'none';
    } else {
        fields.style.display = 'block';
        if (masterUrlGroup) masterUrlGroup.style.display = role === 'slave' ? 'block' : 'none';
        const adv = document.getElementById('cf-advertise-group');
        if (adv) adv.style.display = role === 'slave' ? 'block' : 'none';
    }
}
