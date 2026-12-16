async function renderSettings() {
    const el = document.getElementById('page-content');
    el.innerHTML = '<div class="page-header"><h1>' + t('settings.title') + '</h1></div><div id="settings-content">' + t('common.loading') + '</div>';
    try {
        const [mm, resolver, transfer, fwd, webhooks, policies, serverStatus] = await Promise.all([
            API.get('/api/settings/maxmind').catch(() => ({})),
            API.get('/api/settings/resolver').catch(() => ({ enabled: false, allow_from: [] })),
            API.get('/api/settings/transfer').catch(() => ({ allow: [], notify: [] })),
            API.get('/api/settings/forwarder').catch(() => null),
            API.get('/api/webhooks').catch(() => ({ webhooks: [] })),
            API.get('/api/policies').catch(() => []),
            API.get('/api/settings/server-status').catch(() => ({})),
        ]);

        // Server overview (read-only, set via command line flags)
        let html = `
        <div class="card"><div class="card-header"><h3>${t('settings.serverStatus')}</h3>
            <span class="badge badge-info">${escHtml(serverStatus.version || '')}</span></div>
            <p class="text-sm text-muted mb-1">${t('settings.serverStatusDesc')}</p>
            <div class="card-grid" style="margin-top:0.8rem">
                <div class="stat-card"><div class="stat-label">DNS (UDP/TCP)</div>
                    <div class="stat-value text-sm">${escHtml(serverStatus.dns_address || '-')}</div></div>
                <div class="stat-card"><div class="stat-label">${t('settings.webPanel')}</div>
                    <div class="stat-value text-sm">${escHtml(serverStatus.http_address || '-')}</div></div>
                <div class="stat-card"><div class="stat-label">DNS-over-HTTPS</div>
                    <div class="stat-value text-sm ${serverStatus.doh_enabled ? 'success' : ''}">${serverStatus.doh_enabled ? escHtml(serverStatus.doh_address) : t('common.off')}</div></div>
                <div class="stat-card"><div class="stat-label">DNS-over-TLS</div>
                    <div class="stat-value text-sm ${serverStatus.dot_enabled ? 'success' : ''}">${serverStatus.dot_enabled ? escHtml(serverStatus.dot_address) : t('common.off')}</div></div>
                <div class="stat-card"><div class="stat-label">${t('settings.rrl')}</div>
                    <div class="stat-value text-sm ${serverStatus.rrl_enabled ? 'success' : ''}">${serverStatus.rrl_enabled ? escHtml(serverStatus.rrl_rate) + ' req/s' : t('common.off')}</div></div>
            </div>
        </div>`;

        // Recursive resolver + ACL
        html += `
        <div class="card"><div class="card-header"><h3>${t('settings.resolver')}</h3></div>
            <p class="text-sm text-muted mb-1">${t('settings.resolverDesc')}</p>
            <div class="toggle-group">
                <label class="toggle-switch">
                    <input type="checkbox" id="resolver-toggle" ${resolver.enabled ? 'checked' : ''}>
                    <span class="toggle-slider"></span>
                </label>
                <span class="toggle-status ${resolver.enabled ? 'on' : 'off'}">${resolver.enabled ? t('common.enabled') : t('common.disabled')}</span>
            </div>
            ${resolver.forwarder_enabled ? `<p class="text-sm text-muted">${t('settings.resolverForwarderNote')}</p>` : ''}
            <div class="form-group mt-1">
                <label>${t('settings.recursionAllow')}</label>
                <textarea id="resolver-allow" rows="3" placeholder="127.0.0.1&#10;192.168.0.0/16&#10;10.0.0.0/8">${escHtml((resolver.allow_from || []).join('\n'))}</textarea>
                <small class="text-muted">${t('settings.recursionAllowHelp')}</small>
            </div>
            <button class="btn btn-primary" onclick="saveResolver()">${t('common.save')}</button>
        </div>`;

        // Zone transfers (AXFR) / NOTIFY
        html += `
        <div class="card"><div class="card-header"><h3>${t('settings.transfer')}</h3></div>
            <p class="text-sm text-muted mb-1">${t('settings.transferDesc')}</p>
            <div class="form-row">
                <div class="form-group"><label>${t('settings.axfrAllow')}</label>
                    <textarea id="xfr-allow" rows="3" placeholder="192.0.2.53&#10;2001:db8::53">${escHtml((transfer.allow || []).join('\n'))}</textarea>
                    <small class="text-muted">${t('settings.axfrAllowHelp')}</small></div>
                <div class="form-group"><label>${t('settings.notifyTargets')}</label>
                    <textarea id="xfr-notify" rows="3" placeholder="192.0.2.53&#10;192.0.2.54:5353">${escHtml((transfer.notify || []).join('\n'))}</textarea>
                    <small class="text-muted">${t('settings.notifyTargetsHelp')}</small></div>
            </div>
            <button class="btn btn-primary" onclick="saveTransfer()">${t('common.save')}</button>
        </div>`;

        // Forwarder section
        if (fwd !== null) {
            const upstreams = fwd.upstreams || [];
            html += `
            <div class="card"><div class="card-header"><h3>${t('settings.forwarder')}</h3></div>
                <p class="text-sm text-muted mb-1">${t('settings.forwarderDesc')}</p>
                <div class="toggle-group mb-2">
                    <label class="toggle-switch">
                        <input type="checkbox" id="fwd-toggle" ${fwd.enabled ? 'checked' : ''}>
                        <span class="toggle-slider"></span>
                    </label>
                    <span class="toggle-status ${fwd.enabled ? 'on' : 'off'}">${fwd.enabled ? t('common.enabled') : t('common.disabled')}</span>
                </div>
                <div id="fwd-upstreams">`;
            for (let i = 0; i < upstreams.length; i++) {
                html += fwdUpstreamRow(i, upstreams[i]);
            }
            html += `</div>
                <button type="button" class="btn btn-outline btn-sm mt-1" onclick="addFwdUpstream()">${t('settings.fwdAddUpstream')}</button>
                <div class="toggle-group mt-2">
                    <label class="toggle-switch">
                        <input type="checkbox" id="fwd-dnssec" ${fwd.dnssec ? 'checked' : ''}>
                        <span class="toggle-slider"></span>
                    </label>
                    <div>
                        <strong>${t('settings.dnssec')}</strong>
                        <p class="text-sm text-muted">${t('settings.dnssecDesc')}</p>
                    </div>
                </div>
                <div class="toggle-group">
                    <label class="toggle-switch">
                        <input type="checkbox" id="fwd-ecs" ${fwd.ecs ? 'checked' : ''}>
                        <span class="toggle-slider"></span>
                    </label>
                    <div>
                        <strong>${t('settings.ecs')}</strong>
                        <p class="text-sm text-muted">${t('settings.ecsDesc')}</p>
                    </div>
                </div>
                <button class="btn btn-primary mt-1" onclick="saveForwarder()">${t('common.save')}</button>
            </div>`;
        }

        // Policies
        html += `
        <div class="card"><div class="card-header"><h3>${t('settings.policies')}</h3>
            <button class="btn btn-outline btn-sm" onclick="addPolicyModal()">${t('settings.polAddPolicy')}</button></div>
            <p class="text-sm text-muted mb-1">${t('settings.policiesDesc')}</p>
            <div id="policies-list">`;
        if (policies && policies.length > 0) {
            html += renderTable([
                { label: t('settings.polName'), key: 'name' },
                { label: t('settings.polSubnets'), render: r => escHtml((r.subnets || []).join(', ')) },
                { label: t('settings.polAction'), render: r => `<span class="badge ${r.action==='block'?'badge-danger':r.action==='bypass'?'badge-success':'badge-info'}">${escHtml(policyActionLabel(r.action))}</span>` },
                { label: t('common.actions'), render: r => `<button class="btn btn-danger btn-sm" onclick="deletePolicy(${jsArg(r.id)})">${t('common.delete')}</button>` },
            ], policies);
        } else {
            html += `<div class="empty-state"><p>${t('common.noData')}</p></div>`;
        }
        html += `</div></div>`;

        // Webhooks
        const hooks = Array.isArray(webhooks) ? webhooks : ((webhooks && webhooks.webhooks) || []);
        html += `
        <div class="card"><div class="card-header"><h3>${t('settings.webhooks')}</h3>
            <button class="btn btn-outline btn-sm" onclick="addWebhookModal()">${t('settings.whAddWebhook')}</button></div>
            <p class="text-sm text-muted mb-1">${t('settings.webhooksDesc')}</p>
            <div id="webhooks-list">`;
        if (hooks.length > 0) {
            html += renderTable([
                { label: t('settings.whName'), key: 'name' },
                { label: t('settings.whUrl'), render: r => `<code style="font-size:0.75rem">${escHtml(r.url)}</code>` },
                { label: t('settings.whEvents'), render: r => {
                    const evts = (r.events && r.events.length) ? r.events : ['*'];
                    return evts.map(e => `<span class="badge badge-info">${escHtml(e === '*' ? t('settings.whAllEvents') : e)}</span>`).join(' ');
                }},
                { label: t('settings.whEnabled'), render: r => r.enabled ? `<span class="badge badge-success">${t('common.on')}</span>` : `<span class="badge badge-danger">${t('common.off')}</span>` },
                { label: t('common.actions'), render: r => `<button class="btn btn-danger btn-sm" onclick="deleteWebhook(${jsArg(r.id)})">${t('common.delete')}</button>` },
            ], hooks);
        } else {
            html += `<div class="empty-state"><p>${t('common.noData')}</p></div>`;
        }
        html += `</div>
            <button class="btn btn-outline btn-sm mt-1" onclick="testWebhook()">${t('settings.whTest')}</button>
        </div>`;

        // GeoIP
        html += `
        <div class="card"><div class="card-header"><h3>${t('settings.geoip')}</h3></div>
            <p class="text-sm text-muted mb-1">${t('settings.geoipDesc')}</p>
            <div class="card-grid" style="margin-bottom:1rem">
                <div class="stat-card"><div class="stat-label">${t('common.status')}</div>
                    <div class="stat-value ${mm.enabled ? 'success' : 'warning'}">${mm.enabled ? t('common.active') : t('common.inactive')}</div></div>
                <div class="stat-card"><div class="stat-label">${t('settings.lastDownload')}</div>
                    <div class="stat-value text-sm">${mm.last_download ? escHtml(new Date(mm.last_download).toLocaleString(i18n.lang)) : t('common.never')}</div></div>
            </div>
            <form id="maxmind-form">
                <div class="form-row">
                    <div class="form-group"><label>${t('settings.accountId')}</label>
                        <input type="text" id="mm-account-id" value="${escHtml(mm.account_id || '')}" placeholder="${t('settings.accountIdPlaceholder')}"></div>
                    <div class="form-group"><label>${t('settings.licenseKey')}</label>
                        <input type="text" id="mm-license-key" value="${escHtml(mm.license_key || '')}" placeholder="${t('settings.licenseKeyPlaceholder')}" required autocomplete="off"></div>
                </div>
                <div class="btn-group" style="margin-top:0.5rem">
                    <button type="submit" class="btn btn-primary">${t('settings.saveDownload')}</button>
                    ${mm.configured ? '<button type="button" class="btn btn-outline" onclick="redownloadGeoIP()">' + t('settings.redownload') + '</button>' : ''}
                </div>
            </form>
            ${mm.db_path ? '<p class="text-sm text-muted mt-1">' + t('settings.dbPath') + ' <code>' + escHtml(mm.db_path) + '</code></p>' : ''}
        </div>`;

        // Backup / Restore
        html += `
        <div class="card"><div class="card-header"><h3>${t('settings.backup')}</h3></div>
            <p class="text-sm text-muted mb-1">${t('settings.backupDesc')}</p>
            <div class="btn-group mt-1">
                <button class="btn btn-primary" onclick="downloadBackup()">${t('settings.downloadBackup')}</button>
                <button class="btn btn-outline" onclick="document.getElementById('restore-file').click()">${t('settings.restoreBackup')}</button>
                <input type="file" id="restore-file" accept=".zip" style="display:none" onchange="uploadRestore(this)">
            </div>
            <div id="restore-result"></div>
        </div>`;

        // Version & Updates
        html += `
        <div class="card"><div class="card-header"><h3>${t('settings.version')}</h3></div>
            <div class="card-grid" style="margin-bottom:1rem">
                <div class="stat-card"><div class="stat-label">${t('settings.currentVersion')}</div>
                    <div class="stat-value accent">${escHtml(serverStatus.version || '-')}</div></div>
                <div class="stat-card" id="update-card"><div class="stat-label">${t('settings.latestVersion')}</div>
                    <div class="stat-value" id="latest-version">—</div></div>
            </div>
            <button class="btn btn-outline btn-sm" id="check-update-btn" onclick="checkForUpdates()">${t('settings.checkUpdates')}</button>
            <span id="update-result" class="text-sm" style="margin-left:0.5rem"></span>
        </div>`;

        // Audit Log
        html += `
        <div class="card"><div class="card-header"><h3>${t('settings.auditLog')}</h3></div>
            <div id="audit-log-content">${t('common.loading')}</div>
        </div>`;

        document.getElementById('settings-content').innerHTML = html;
        loadAuditLog();

        document.getElementById('maxmind-form').addEventListener('submit', async (e) => {
            e.preventDefault();
            try {
                showToast(t('settings.downloading'), 'info');
                await API.request('PUT', '/api/settings/maxmind', {
                    account_id: document.getElementById('mm-account-id').value,
                    license_key: document.getElementById('mm-license-key').value,
                }, { timeout: 180000 });
                showToast(t('settings.downloaded'), 'success');
                renderSettings();
            } catch (err) { showToast(err.message, 'error'); }
        });
    } catch (err) {
        document.getElementById('settings-content').innerHTML = '<div class="error-msg">' + escHtml(err.message) + '</div>';
    }
}

function splitLines(text) {
    return (text || '').split(/[\n,;]+/).map(s => s.trim()).filter(Boolean);
}

async function saveResolver() {
    const enabled = document.getElementById('resolver-toggle').checked;
    const allow_from = splitLines(document.getElementById('resolver-allow').value);
    try {
        await API.put('/api/settings/resolver', { enabled, allow_from });
        showToast(enabled ? t('settings.resolverEnabled') : t('settings.resolverDisabled'), 'success');
        renderSettings();
    } catch (err) { showToast(err.message, 'error'); }
}

async function saveTransfer() {
    try {
        await API.put('/api/settings/transfer', {
            allow: splitLines(document.getElementById('xfr-allow').value),
            notify: splitLines(document.getElementById('xfr-notify').value),
        });
        showToast(t('settings.transferSaved'), 'success');
        renderSettings();
    } catch (err) { showToast(err.message, 'error'); }
}

const FWD_PLACEHOLDERS = {
    doh: 'https://1.1.1.1/dns-query',
    dot: '1.1.1.1:853',
    udp: '9.9.9.9:53',
    tcp: '9.9.9.9:53',
};

function fwdUpstreamRow(i, us) {
    us = us || {name: '', address: '', type: 'doh'};
    const type = us.type || 'doh';
    return `<div class="form-row fwd-row" data-idx="${i}" style="align-items:flex-end;margin-bottom:0.5rem">
        <div class="form-group" style="flex:1"><label>${t('settings.fwdName')}</label>
            <input type="text" class="fwd-name" value="${escHtml(us.name || '')}" placeholder="Cloudflare"></div>
        <div class="form-group" style="flex:2"><label>${t('settings.fwdAddress')}</label>
            <input type="text" class="fwd-addr" value="${escHtml(us.address || '')}" placeholder="${escHtml(FWD_PLACEHOLDERS[type] || '')}"></div>
        <div class="form-group" style="flex:0 0 110px"><label>${t('settings.fwdType')}</label>
            <select class="fwd-type" onchange="this.closest('.fwd-row').querySelector('.fwd-addr').placeholder = FWD_PLACEHOLDERS[this.value] || ''">
                <option value="doh" ${type==='doh'?'selected':''}>DoH</option>
                <option value="dot" ${type==='dot'?'selected':''}>DoT</option>
                <option value="udp" ${type==='udp'?'selected':''}>UDP</option>
                <option value="tcp" ${type==='tcp'?'selected':''}>TCP</option>
            </select></div>
        <button type="button" class="btn btn-danger btn-sm" onclick="this.closest('.fwd-row').remove()" style="margin-bottom:0.4rem">${t('common.delete')}</button>
    </div>`;
}

function addFwdUpstream() {
    const container = document.getElementById('fwd-upstreams');
    const idx = container.querySelectorAll('.fwd-row').length;
    container.insertAdjacentHTML('beforeend', fwdUpstreamRow(idx, null));
}

async function saveForwarder() {
    const enabled = document.getElementById('fwd-toggle').checked;
    const dnssec = document.getElementById('fwd-dnssec').checked;
    const ecs = document.getElementById('fwd-ecs').checked;
    const rows = document.querySelectorAll('.fwd-row');
    const upstreams = [];
    rows.forEach(row => {
        const name = row.querySelector('.fwd-name').value.trim();
        const address = row.querySelector('.fwd-addr').value.trim();
        const type = row.querySelector('.fwd-type').value;
        if (address) {
            upstreams.push({ name: name || address, address, type });
        }
    });
    try {
        await API.put('/api/settings/forwarder', { enabled, upstreams, dnssec, ecs });
        showToast(t('settings.forwarderSaved'), 'success');
        renderSettings();
    } catch (err) { showToast(err.message, 'error'); }
}

async function redownloadGeoIP() {
    try {
        showToast(t('settings.redownloading'), 'info');
        await API.request('POST', '/api/settings/maxmind/download', null, { timeout: 180000 });
        showToast(t('settings.redownloaded'), 'success');
        renderSettings();
    } catch (err) { showToast(err.message, 'error'); }
}

async function downloadBackup() {
    try {
        await API.download('/api/backup', 'netio.dns-server-backup.zip');
        showToast(t('settings.backupDownloaded'), 'success');
    } catch (err) { showToast(err.message, 'error'); }
}

async function uploadRestore(input) {
    if (!input.files[0]) return;
    if (!confirm(t('settings.restoreConfirm'))) { input.value = ''; return; }
    const form = new FormData();
    form.append('backup', input.files[0]);
    try {
        const data = await API.request('POST', '/api/restore', form, { timeout: 300000 });
        showToast(t('settings.restoreComplete', { count: data.files_restored }), 'success');
        const box = document.getElementById('restore-result');
        if (box) {
            let html = `<div class="alert ${data.restart_required ? 'alert-warning' : 'alert-success'} mt-1">`;
            html += `<p>${t('settings.restoreZones', { count: (data.zones || []).length })}</p>`;
            if (data.restart_required) html += `<p><strong>${t('settings.restoreRestart')}</strong></p>`;
            if (data.problems && data.problems.length) {
                html += '<ul class="text-sm">' + data.problems.map(p => '<li>' + escHtml(p) + '</li>').join('') + '</ul>';
            }
            html += '</div>';
            box.innerHTML = html;
        }
    } catch (err) {
        showToast(err.message, 'error');
    } finally {
        input.value = '';
    }
}

async function loadAuditLog() {
    try {
        const entries = await API.get('/api/audit?limit=100');
        const el = document.getElementById('audit-log-content');
        if (!el) return;
        if (!entries || entries.length === 0) {
            el.innerHTML = `<p class="text-muted">${t('settings.noAuditEntries')}</p>`;
            return;
        }
        el.innerHTML = renderTable(
            [
                { label: t('settings.auditTime'), render: r => escHtml(new Date(r.timestamp).toLocaleString(i18n.lang)) },
                { label: t('settings.auditUser'), key: 'user' },
                { label: t('settings.auditAction'), render: r => `<span class="badge ${String(r.action).includes('fail') ? 'badge-danger' : 'badge-info'}">${escHtml(r.action)}</span>` },
                { label: t('settings.auditDetail'), key: 'detail' },
                { label: t('settings.auditIP'), key: 'ip' },
            ],
            entries
        );
    } catch (err) {
        const el = document.getElementById('audit-log-content');
        if (el) el.innerHTML = '<div class="error-msg">' + escHtml(err.message) + '</div>';
    }
}

// --- Webhooks ---

const WEBHOOK_EVENTS = ['*', 'server_start', 'upstream_down', 'high_block_rate', 'login_failed', 'backup_created', 'zone_changed', 'cert_expiring'];

function addWebhookModal() {
    const evtCheckboxes = WEBHOOK_EVENTS.map(e =>
        `<label style="display:flex;align-items:center;gap:0.4rem;padding:0.25rem 0">
            <input type="checkbox" class="wh-event" value="${e}" ${e === '*' ? 'checked' : ''}> <span style="font-size:0.85rem">${e === '*' ? t('settings.whAllEvents') : e.replace(/_/g, ' ')}</span>
        </label>`
    ).join('');
    openModal(t('settings.whAddWebhook'), `
        <div class="form-group"><label>${t('settings.whName')}</label>
            <input type="text" id="wh-name" placeholder="My Webhook"></div>
        <div class="form-group"><label>${t('settings.whUrl')}</label>
            <input type="text" id="wh-url" placeholder="https://hooks.example.com/..."></div>
        <div class="form-group"><label>${t('settings.whSecret')}</label>
            <input type="text" id="wh-secret" placeholder="${t('settings.whSecretPlaceholder')}" autocomplete="off">
            <small class="text-muted">${t('settings.whSecretHelp')}</small></div>
        <div class="form-group"><label>${t('settings.whEvents')}</label>
            <div style="display:grid;grid-template-columns:1fr 1fr;gap:0">${evtCheckboxes}</div></div>
        <button class="btn btn-primary mt-1" onclick="saveWebhook()">${t('common.save')}</button>
    `);
}

async function saveWebhook() {
    const name = document.getElementById('wh-name')?.value;
    const url = document.getElementById('wh-url')?.value;
    const secret = document.getElementById('wh-secret')?.value || '';
    if (!url) return;
    let events = Array.from(document.querySelectorAll('.wh-event:checked')).map(el => el.value);
    if (events.includes('*')) events = [];
    try {
        await API.post('/api/webhooks', { name, url, secret, enabled: true, events });
        showToast(t('settings.whAdded'), 'success');
        closeModal();
        renderSettings();
    } catch (err) { showToast(err.message, 'error'); }
}

async function deleteWebhook(id) {
    if (!confirm(t('common.confirmDelete'))) return;
    try {
        await API.delete('/api/webhooks/' + encodeURIComponent(id));
        showToast(t('settings.whDeleted'), 'success');
        renderSettings();
    } catch (err) { showToast(err.message, 'error'); }
}

async function testWebhook() {
    try {
        await API.post('/api/webhooks/test');
        showToast(t('settings.whTestSuccess'), 'success');
    } catch (err) { showToast(err.message, 'error'); }
}

// --- Policies ---

function policyActionLabel(action) {
    if (action === 'bypass') return t('settings.polBypass');
    if (action === 'block') return t('settings.polBlock');
    if (action === 'allow') return t('settings.polAllow');
    return action;
}

function addPolicyModal() {
    openModal(t('settings.polAddPolicy'), `
        <div class="form-group"><label>${t('settings.polName')}</label>
            <input type="text" id="pol-name" placeholder="Office Network"></div>
        <div class="form-group"><label>${t('settings.polSubnets')}</label>
            <input type="text" id="pol-subnets" placeholder="192.168.1.0/24, 10.0.0.0/8"></div>
        <div class="form-group"><label>${t('settings.polAction')}</label>
            <select id="pol-action" onchange="document.getElementById('pol-action-help').textContent = t('settings.polHelp.' + this.value)">
                <option value="bypass">${t('settings.polBypass')}</option>
                <option value="block">${t('settings.polBlock')}</option>
                <option value="allow">${t('settings.polAllow')}</option>
            </select>
            <small class="text-muted" id="pol-action-help">${t('settings.polHelp.bypass')}</small></div>
        <button class="btn btn-primary" onclick="savePolicy()">${t('common.save')}</button>
    `);
}

async function savePolicy() {
    const name = document.getElementById('pol-name')?.value;
    const subnets = splitLines(document.getElementById('pol-subnets')?.value);
    const action = document.getElementById('pol-action')?.value;
    if (!name || subnets.length === 0) return;
    try {
        await API.post('/api/policies', { name, subnets, action, enabled: true });
        showToast(t('settings.polAdded'), 'success');
        closeModal();
        renderSettings();
    } catch (err) { showToast(err.message, 'error'); }
}

async function deletePolicy(id) {
    if (!confirm(t('common.confirmDelete'))) return;
    try {
        await API.delete('/api/policies/' + encodeURIComponent(id));
        showToast(t('settings.polDeleted'), 'success');
        renderSettings();
    } catch (err) { showToast(err.message, 'error'); }
}

// --- Version Check ---

async function checkForUpdates() {
    const btn = document.getElementById('check-update-btn');
    const result = document.getElementById('update-result');
    const latestEl = document.getElementById('latest-version');
    if (btn) { btn.disabled = true; btn.textContent = t('common.loading'); }
    if (result) result.textContent = '';
    try {
        const data = await API.get('/api/version/check');
        if (latestEl) latestEl.textContent = data.latest_version || '?';
        if (data.update_available) {
            const card = document.getElementById('update-card');
            if (card) card.classList.add('update-available');
            if (result) result.innerHTML = `
                <div style="margin-top:0.8rem">
                    <span class="badge badge-success" style="font-size:0.85rem">${t('settings.updateAvailable')}</span>
                    <p class="text-sm text-muted mt-1">${t('settings.updateInstructions')}</p>
                    ${/^https:\/\/github\.com\//.test(data.release_url || '') ? `<a class="btn btn-sm btn-outline mt-1" href="${escHtml(data.release_url)}" target="_blank" rel="noopener noreferrer">${t('settings.viewRelease')}</a>` : ''}
                </div>`;
        } else {
            if (result) result.innerHTML = `<span class="text-success">${t('settings.upToDate')}</span>`;
        }
    } catch (err) {
        if (result) result.innerHTML = `<span class="text-danger">${t('settings.updateCheckFailed')}</span>`;
    }
    if (btn) { btn.disabled = false; btn.textContent = t('settings.checkUpdates'); }
}
