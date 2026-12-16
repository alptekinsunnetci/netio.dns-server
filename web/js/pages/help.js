let helpTab = 'guide';

function renderHelp() {
    const el = document.getElementById('page-content');
    el.innerHTML = `
        <div class="page-header"><h1>${t('help.title')}</h1></div>
        <div class="btn-group pill-tabs mb-1">
            <button class="btn ${helpTab==='guide'?'btn-primary':'btn-outline'}" onclick="helpTab='guide';renderHelp()">${t('help.guideTab')}</button>
            <button class="btn ${helpTab==='api'?'btn-primary':'btn-outline'}" onclick="helpTab='api';renderHelp()">${t('help.apiTab')}</button>
        </div>
        <div id="help-content"></div>`;
    if (helpTab === 'guide') renderGuide();
    else renderAPIRef();
}

function renderGuide() {
    const sections = [
        { key: 'dns', items: ['createZone','addRecord','geodns','reverseZone','ddns','templates'] },
        { key: 'security', items: ['blocklist','profiles','safeSearch','policies'] },
        { key: 'monitoring', items: ['querylog','cache'] },
        { key: 'tools', items: ['lookup'] },
        { key: 'admin', items: ['users','cluster','forwarder','recursion','transfer','backup','webhooks','totp'] },
    ];
    let html = '';
    for (const sec of sections) {
        html += `<div class="card"><div class="card-header"><h3>${t('help.guide.' + sec.key)}</h3></div>`;
        for (const item of sec.items) {
            html += `<details class="help-section">
                <summary>${t('help.guide.' + item + '.title')}</summary>
                <div class="help-body">${t('help.guide.' + item + '.body')}</div>
            </details>`;
        }
        html += '</div>';
    }
    document.getElementById('help-content').innerHTML = html;
}

function renderAPIRef() {
    const groups = [
        { key: 'auth', endpoints: [
            ['POST', '/api/auth/login', 'help.api.auth.login', false, false],
            ['POST', '/api/auth/refresh', 'help.api.auth.refresh', true, false],
            ['GET', '/api/auth/me', 'help.api.auth.me', true, false],
            ['PUT', '/api/profile/password', 'help.api.auth.password', true, false],
        ]},
        { key: 'totp', endpoints: [
            ['GET', '/api/auth/totp/status', 'help.api.totp.status', true, false],
            ['POST', '/api/auth/totp/setup', 'help.api.totp.setup', true, false],
            ['POST', '/api/auth/totp/enable', 'help.api.totp.enable', true, false],
            ['POST', '/api/auth/totp/disable', 'help.api.totp.disable', true, false],
        ]},
        { key: 'zones', endpoints: [
            ['GET', '/api/zones', 'help.api.zones.list', true, false],
            ['POST', '/api/zones', 'help.api.zones.create', true, true],
            ['GET', '/api/zones/{zone}', 'help.api.zones.get', true, false],
            ['PUT', '/api/zones/{zone}', 'help.api.zones.update', true, false],
            ['DELETE', '/api/zones/{zone}', 'help.api.zones.delete', true, true],
            ['GET', '/api/zones/search?q=', 'help.api.zones.search', true, false],
            ['GET', '/api/zones/{zone}/export-bind', 'help.api.zones.export', true, false],
            ['POST', '/api/zones/import-bind', 'help.api.zones.import', true, true],
        ]},
        { key: 'records', endpoints: [
            ['GET', '/api/zones/{zone}/records', 'help.api.records.list', true, false],
            ['POST', '/api/zones/{zone}/records', 'help.api.records.create', true, false],
            ['PUT', '/api/zones/{zone}/records/{idx}', 'help.api.records.update', true, false],
            ['DELETE', '/api/zones/{zone}/records/{idx}', 'help.api.records.delete', true, false],
        ]},
        { key: 'templates', endpoints: [
            ['GET', '/api/templates', 'help.api.templates.list', true, false],
            ['POST', '/api/templates', 'help.api.templates.create', true, true],
            ['GET', '/api/templates/{id}', 'help.api.templates.get', true, false],
            ['PUT', '/api/templates/{id}', 'help.api.templates.update', true, true],
            ['DELETE', '/api/templates/{id}', 'help.api.templates.delete', true, true],
        ]},
        { key: 'blocklist', endpoints: [
            ['GET', '/api/blocklist/config', 'help.api.bl.config', true, true],
            ['PUT', '/api/blocklist/config', 'help.api.bl.configUpdate', true, true],
            ['GET', '/api/blocklist/lists', 'help.api.bl.lists', true, true],
            ['POST', '/api/blocklist/lists', 'help.api.bl.addList', true, true],
            ['PUT', '/api/blocklist/lists/{id}', 'help.api.bl.updateList', true, true],
            ['DELETE', '/api/blocklist/lists/{id}', 'help.api.bl.deleteList', true, true],
            ['POST', '/api/blocklist/lists/{id}/update', 'help.api.bl.refreshList', true, true],
            ['POST', '/api/blocklist/update', 'help.api.bl.refreshAll', true, true],
            ['GET', '/api/blocklist/whitelist', 'help.api.bl.whitelist', true, true],
            ['PUT', '/api/blocklist/whitelist', 'help.api.bl.whitelistUpdate', true, true],
            ['GET', '/api/blocklist/stats', 'help.api.bl.stats', true, true],
            ['GET', '/api/blocklist/categories', 'help.api.bl.categories', true, true],
        ]},
        { key: 'profiles', endpoints: [
            ['GET', '/api/profiles', 'help.api.prof.list', true, true],
            ['POST', '/api/profiles', 'help.api.prof.create', true, true],
            ['PUT', '/api/profiles/{id}', 'help.api.prof.update', true, true],
            ['DELETE', '/api/profiles/{id}', 'help.api.prof.delete', true, true],
            ['GET', '/api/profiles/categories', 'help.api.prof.categories', true, true],
        ]},
        { key: 'policies', endpoints: [
            ['GET', '/api/policies', 'help.api.pol.list', true, true],
            ['POST', '/api/policies', 'help.api.pol.create', true, true],
            ['PUT', '/api/policies/{id}', 'help.api.pol.update', true, true],
            ['DELETE', '/api/policies/{id}', 'help.api.pol.delete', true, true],
        ]},
        { key: 'cache', endpoints: [
            ['GET', '/api/cache/stats', 'help.api.cache.stats', true, false],
            ['DELETE', '/api/cache', 'help.api.cache.flush', true, true],
            ['DELETE', '/api/cache/{zone}', 'help.api.cache.flushZone', true, true],
        ]},
        { key: 'querylog', endpoints: [
            ['GET', '/api/stats/queries?limit=', 'help.api.ql.recent', true, false],
            ['GET', '/api/logs/days', 'help.api.ql.days', true, true],
            ['GET', '/api/logs/{date}', 'help.api.ql.byDate', true, true],
            ['GET', '/api/logs/{date}/export', 'help.api.ql.export', true, true],
        ]},
        { key: 'settings', endpoints: [
            ['GET', '/api/settings/resolver', 'help.api.set.resolver', true, true],
            ['PUT', '/api/settings/resolver', 'help.api.set.resolverUpdate', true, true],
            ['GET', '/api/settings/forwarder', 'help.api.set.forwarder', true, true],
            ['PUT', '/api/settings/forwarder', 'help.api.set.forwarderUpdate', true, true],
            ['GET', '/api/settings/maxmind', 'help.api.set.maxmind', true, true],
            ['PUT', '/api/settings/maxmind', 'help.api.set.maxmindUpdate', true, true],
            ['POST', '/api/settings/maxmind/download', 'help.api.set.maxmindDl', true, true],
            ['GET', '/api/settings/transfer', 'help.api.set.transfer', true, true],
            ['PUT', '/api/settings/transfer', 'help.api.set.transferUpdate', true, true],
            ['GET', '/api/settings/server-status', 'help.api.set.serverStatus', true, true],
        ]},
        { key: 'users', endpoints: [
            ['GET', '/api/users', 'help.api.users.list', true, true],
            ['POST', '/api/users', 'help.api.users.create', true, true],
            ['PUT', '/api/users/{id}', 'help.api.users.update', true, true],
            ['DELETE', '/api/users/{id}', 'help.api.users.delete', true, true],
        ]},
        { key: 'cluster', endpoints: [
            ['GET', '/api/cluster/config', 'help.api.cluster.get', true, true],
            ['PUT', '/api/cluster/config', 'help.api.cluster.update', true, true],
        ]},
        { key: 'webhooks', endpoints: [
            ['GET', '/api/webhooks', 'help.api.wh.list', true, true],
            ['POST', '/api/webhooks', 'help.api.wh.create', true, true],
            ['DELETE', '/api/webhooks/{id}', 'help.api.wh.delete', true, true],
            ['POST', '/api/webhooks/test', 'help.api.wh.test', true, true],
        ]},
        { key: 'ddns', endpoints: [
            ['GET', '/api/ddns/update?key=&hostname=&ip=', 'help.api.ddns.update', false, false],
            ['GET', '/api/ddns/keys', 'help.api.ddns.list', true, true],
            ['POST', '/api/ddns/keys', 'help.api.ddns.create', true, true],
            ['DELETE', '/api/ddns/keys/{id}', 'help.api.ddns.delete', true, true],
        ]},
        { key: 'tools', endpoints: [
            ['POST', '/api/tools/lookup', 'help.api.tools.lookup', true, false],
            ['POST', '/api/tools/auto-ptr', 'help.api.tools.autoptr', true, true],
        ]},
        { key: 'system', endpoints: [
            ['GET', '/api/version', 'help.api.sys.version', false, false],
            ['GET', '/api/version/check', 'help.api.sys.versionCheck', true, true],
            ['GET', '/healthz', 'help.api.sys.health', false, false],
            ['GET', '/api/stats', 'help.api.sys.stats', true, false],
            ['GET', '/api/stats/hourly', 'help.api.sys.hourly', true, false],
            ['GET', '/api/backup', 'help.api.sys.backup', true, true],
            ['POST', '/api/restore', 'help.api.sys.restore', true, true],
            ['GET', '/api/audit', 'help.api.sys.audit', true, true],
        ]},
    ];

    let html = `<p class="text-muted mb-1">${t('help.api.intro')}</p>`;
    for (const g of groups) {
        html += `<div class="card"><div class="api-group">
            <div class="card-header"><h3>${t('help.api.group.' + g.key)}</h3></div>`;
        for (const [method, path, descKey, auth, admin] of g.endpoints) {
            const badges = (auth ? `<span class="api-badge auth">Auth</span>` : '') +
                           (admin ? ` <span class="api-badge admin">Admin</span>` : '');
            html += `<div class="api-endpoint">
                <span class="api-method ${method.toLowerCase()}">${method}</span>
                <span class="api-path">${escHtml(path)}</span>
                ${badges}
                <span class="api-desc">— ${t(descKey)}</span>
            </div>`;
        }
        html += '</div></div>';
    }
    document.getElementById('help-content').innerHTML = html;
}
