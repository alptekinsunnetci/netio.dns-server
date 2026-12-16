async function renderZones() {
    const el = document.getElementById('page-content');
    el.innerHTML = `
        <div class="page-header">
            <h1>${t('zones.title')}</h1>
            ${API.isAdmin() ? `<div class="btn-group">
                <button class="btn btn-primary" onclick="showCreateZoneModal()">${t('zones.newZone')}</button>
                <button class="btn btn-outline" onclick="showCreateReverseZoneModal()">${t('zones.newReverse')}</button>
                <button class="btn btn-outline" onclick="showImportZoneModal()">${t('zones.importZone')}</button>
            </div>` : ''}
        </div>
        <div class="filter-bar">
            <input type="text" id="zone-search" placeholder="${t('zones.searchPlaceholder')}" onkeydown="if(event.key==='Enter')searchZones()">
            <button class="btn btn-outline btn-sm" onclick="searchZones()">${t('zones.searchResults')}</button>
        </div>
        <div id="zone-search-results" style="display:none"></div>
        <div id="zones-list">${t('common.loading')}</div>`;
    try {
        const zones = await API.get('/api/zones');
        if (!zones.length) {
            document.getElementById('zones-list').innerHTML = '<div class="empty-state"><p>' + t('zones.noZones') + '</p></div>';
            return;
        }
        document.getElementById('zones-list').innerHTML = renderTable(
            [
                {label: t('zones.zone'), render: r => `<a href="#/zone/${encodeURIComponent(r.zone)}" onclick="App.navigate('zone-detail',${jsArg(r.zone)});return false"><strong>${escHtml(r.zone)}</strong></a>`},
                {label: t('zones.kind'), render: r => r.reverse ? `<span class="badge badge-warning">${t('zones.kindReverse')}</span>` : `<span class="badge badge-info">${t('zones.kindForward')}</span>`},
                {label: t('zones.serial'), key:'serial'},
                {label: t('zones.records'), key:'records'},
                {label: t('common.actions'), render: r => `
                    <div class="btn-group">
                        <button class="btn btn-sm btn-outline" onclick="App.navigate('zone-detail',${jsArg(r.zone)})">${t('zones.manage')}</button>
                        ${API.isAdmin() ? `<button class="btn btn-sm btn-danger" onclick="deleteZone(${jsArg(r.zone)})">${t('common.delete')}</button>` : ''}
                    </div>`
                },
            ],
            zones
        );
    } catch (err) {
        document.getElementById('zones-list').innerHTML = '<div class="error-msg">' + escHtml(err.message) + '</div>';
    }
}

async function showCreateZoneModal() {
    openModal(t('tpl.chooseTemplate'), `<div class="template-grid">${t('common.loading')}</div>`);
    try {
        const templates = await API.get('/api/templates');
        document.getElementById('modal-body').innerHTML = `
            <div class="template-grid">
                ${templates.map(tpl => `
                    <div class="template-card" onclick="showCreateZoneForm(${jsArg(tpl.id)})">
                        <div class="template-name">${escHtml(tpl.name)}</div>
                        <div class="template-desc">${escHtml(tpl.description || '')}</div>
                        <div class="template-badge">${(tpl.records || []).length} ${t('zones.records').toLowerCase()}</div>
                    </div>
                `).join('')}
            </div>
        `;
    } catch (err) {
        document.getElementById('modal-body').innerHTML = '<div class="error-msg">' + escHtml(err.message) + '</div>';
    }
}

async function showCreateZoneForm(templateId) {
    let tpl;
    try {
        tpl = await API.get('/api/templates/' + encodeURIComponent(templateId));
    } catch (err) {
        showToast(t('tpl.notFound'), 'error');
        return;
    }
    const tplRecords = tpl.records || [];

    let preview = '';
    if (tplRecords.length > 0) {
        preview = `<div class="template-preview">
            <div class="template-preview-header">${t('tpl.includedRecords')}</div>
            ${tplRecords.map(r => {
                let val = '';
                if (r.type === 'CNAME') val = escHtml(r.value);
                else if (r.type === 'MX') val = (r.values || []).map(v => escHtml(v.preference + ' ' + v.host)).join('<br>');
                else if (r.type === 'SRV') val = (r.values || []).map(v => escHtml(v.priority + ' ' + v.weight + ' ' + v.port + ' ' + v.target)).join('<br>');
                else if (r.values) val = escHtml(r.values.join(', '));
                return `<div class="template-preview-row">
                    <span class="badge badge-info">${escHtml(r.type)}</span> <strong>${escHtml(r.name)}</strong> &rarr; <code>${val}</code>
                </div>`;
            }).join('')}
        </div>`;
    }

    document.getElementById('modal-title').textContent = t('zones.createZone') + ' \u2014 ' + tpl.name;
    document.getElementById('modal-body').innerHTML = `
        <form id="create-zone-form">
            <div class="form-group"><label>${t('zones.zoneName')}</label><input type="text" id="cz-name" placeholder="example.com." required></div>
            <div class="form-row">
                <div class="form-group"><label>${t('zones.primaryNS')}</label><input type="text" id="cz-mname" placeholder="ns1.example.com." required></div>
                <div class="form-group"><label>${t('zones.contact')}</label><input type="text" id="cz-rname" placeholder="hostmaster.example.com." required></div>
            </div>
            <div class="form-group"><label>${t('zones.nameservers')}</label><input type="text" id="cz-ns" placeholder="ns1.example.com., ns2.example.com." required></div>
            <div class="form-row">
                <div class="form-group"><label>${t('zones.defaultTTL')}</label><input type="number" id="cz-ttl" value="${tpl.ttl_default || 300}"></div>
                <div class="form-group"><label>${t('zones.serial')}</label><input type="number" id="cz-serial" value="${new Date().toISOString().slice(0,10).replace(/-/g,'')}01"></div>
            </div>
            ${preview}
            <button type="submit" class="btn btn-primary btn-block" style="margin-top:1rem">${t('zones.createZone')}</button>
        </form>
    `;

    document.getElementById('create-zone-form').addEventListener('submit', async (e) => {
        e.preventDefault();
        try {
            const zone = document.getElementById('cz-name').value;
            const zoneFQDN = zone.endsWith('.') ? zone : zone + '.';
            const zoneNoDot = zoneFQDN.slice(0, -1);

            const records = tplRecords.map(r => {
                const rec = JSON.parse(JSON.stringify(r));
                const repl = (s) => s.replace(/\{zone\}/g, zoneFQDN).replace(/\{nodot\}/g, zoneNoDot);
                if (rec.value) rec.value = repl(rec.value);
                if (rec.values) {
                    rec.values = rec.values.map(v => {
                        if (typeof v === 'string') return repl(v);
                        if (v.host) v.host = repl(v.host);
                        if (v.target) v.target = repl(v.target);
                        return v;
                    });
                }
                return rec;
            });

            await API.post('/api/zones', {
                zone: zone,
                serial: parseInt(document.getElementById('cz-serial').value),
                ttl_default: parseInt(document.getElementById('cz-ttl').value),
                soa: {
                    mname: document.getElementById('cz-mname').value,
                    rname: document.getElementById('cz-rname').value,
                    refresh: 3600, retry: 600, expire: 604800, negative_ttl: 300,
                },
                ns: document.getElementById('cz-ns').value.split(',').map(s => s.trim()),
                records: records,
            });
            closeModal();
            showToast(t('zones.zoneCreated'), 'success');
            if (tplRecords.length > 0) {
                App.navigate('zone-detail', zoneFQDN);
            } else {
                renderZones();
            }
        } catch (err) { showToast(err.message, 'error'); }
    });
}

async function deleteZone(zone) {
    if (!confirm(t('zones.deleteConfirm', {zone}))) return;
    try {
        await API.del('/api/zones/' + encodeURIComponent(zone));
        showToast(t('zones.zoneDeleted'), 'success');
        renderZones();
    } catch (err) { showToast(err.message, 'error'); }
}

function ipToArpa(input) {
    input = input.trim();

    // IPv6 CIDR: 2001:db8::/32 → 8.b.d.0.1.0.0.2.ip6.arpa.
    const v6Cidr = input.match(/^([0-9a-fA-F:]+)\/(\d{1,3})$/);
    if (v6Cidr && v6Cidr[1].includes(':')) {
        const prefix = parseInt(v6Cidr[2]);
        if (prefix < 4 || prefix > 128 || prefix % 4 !== 0) return null;
        const expanded = expandIPv6(v6Cidr[1]);
        if (!expanded) return null;
        const nibbles = expanded.replace(/:/g, '').split('');
        const keep = prefix / 4;
        return nibbles.slice(0, keep).reverse().join('.') + '.ip6.arpa.';
    }

    // IPv4 CIDR: 192.168.1.0/24
    const v4Cidr = input.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})\/(\d{1,2})$/);
    if (v4Cidr) {
        const octets = [v4Cidr[1], v4Cidr[2], v4Cidr[3], v4Cidr[4]];
        const prefix = parseInt(v4Cidr[5]);
        if (prefix === 24) return `${octets[2]}.${octets[1]}.${octets[0]}.in-addr.arpa.`;
        if (prefix === 16) return `${octets[1]}.${octets[0]}.in-addr.arpa.`;
        if (prefix === 8) return `${octets[0]}.in-addr.arpa.`;
        return null;
    }

    // Plain IPv4 octets: 192.168.1 → 1.168.192.in-addr.arpa.
    const parts = input.replace(/\.$/, '').split('.');
    if (parts.length >= 1 && parts.length <= 3 && parts.every(p => /^\d{1,3}$/.test(p) && parseInt(p) <= 255)) {
        return parts.reverse().join('.') + '.in-addr.arpa.';
    }
    return null;
}

function expandIPv6(addr) {
    let parts = addr.split('::');
    if (parts.length > 2) return null;
    let left = parts[0] ? parts[0].split(':') : [];
    let right = parts.length === 2 ? (parts[1] ? parts[1].split(':') : []) : [];
    if (parts.length === 1 && left.length !== 8) return null;
    const missing = 8 - left.length - right.length;
    if (parts.length === 2 && missing < 0) return null;
    const full = [...left, ...Array(parts.length === 2 ? missing : 0).fill('0'), ...right];
    if (full.length !== 8) return null;
    for (const g of full) {
        if (!/^[0-9a-fA-F]{1,4}$/.test(g)) return null;
    }
    return full.map(g => g.padStart(4, '0')).join(':');
}

function showCreateReverseZoneModal() {
    openModal(t('zones.createReverse'), `
        <form id="create-rzone-form">
            <div class="form-group">
                <label>${t('zones.ipNetwork')}</label>
                <input type="text" id="rz-network" placeholder="e.g. 192.168.1.0/24 or 2001:db8::/32" required>
                <small class="text-muted">${t('zones.ipNetworkHelp')}</small>
            </div>
            <div class="form-group">
                <label>${t('zones.generatedName')}</label>
                <input type="text" id="rz-zonename" readonly class="text-muted">
            </div>
            <div class="form-row">
                <div class="form-group"><label>${t('zones.primaryNS')}</label><input type="text" id="rz-mname" placeholder="ns1.example.com." required></div>
                <div class="form-group"><label>${t('zones.contact')}</label><input type="text" id="rz-rname" placeholder="hostmaster.example.com." required></div>
            </div>
            <div class="form-group"><label>${t('zones.nameservers')}</label><input type="text" id="rz-ns" placeholder="ns1.example.com., ns2.example.com." required></div>
            <div class="form-row">
                <div class="form-group"><label>${t('zones.defaultTTL')}</label><input type="number" id="rz-ttl" value="3600"></div>
                <div class="form-group"><label>${t('zones.serial')}</label><input type="number" id="rz-serial" value="${new Date().toISOString().slice(0,10).replace(/-/g,'')}01"></div>
            </div>
            <button type="submit" class="btn btn-primary btn-block">${t('zones.createReverseBtn')}</button>
        </form>
    `);
    const netInput = document.getElementById('rz-network');
    const zoneInput = document.getElementById('rz-zonename');
    netInput.addEventListener('input', () => {
        const arpa = ipToArpa(netInput.value);
        zoneInput.value = arpa || t('zones.invalidNetwork');
    });
    document.getElementById('create-rzone-form').addEventListener('submit', async (e) => {
        e.preventDefault();
        const arpa = ipToArpa(netInput.value);
        if (!arpa) { showToast(t('zones.invalidNetworkError'), 'error'); return; }
        try {
            await API.post('/api/zones', {
                zone: arpa,
                serial: parseInt(document.getElementById('rz-serial').value),
                ttl_default: parseInt(document.getElementById('rz-ttl').value),
                soa: {
                    mname: document.getElementById('rz-mname').value,
                    rname: document.getElementById('rz-rname').value,
                    refresh: 3600, retry: 600, expire: 604800, negative_ttl: 300,
                },
                ns: document.getElementById('rz-ns').value.split(',').map(s => s.trim()),
                records: [],
            });
            closeModal();
            showToast(t('zones.reverseCreated', {zone: arpa}), 'success');
            renderZones();
        } catch (err) { showToast(err.message, 'error'); }
    });
}

// --- Zone Search ---

async function searchZones() {
    const q = document.getElementById('zone-search')?.value?.trim();
    if (!q) return;
    const container = document.getElementById('zone-search-results');
    container.style.display = 'block';
    container.innerHTML = t('common.loading');
    try {
        const results = await API.get('/api/zones/search?q=' + encodeURIComponent(q));
        if (!results || results.length === 0) {
            container.innerHTML = `<div class="card"><div class="empty-state"><p>${t('common.noData')}</p></div></div>`;
            return;
        }
        container.innerHTML = '<div class="card"><div class="card-header"><h3>' + t('zones.searchResults') + ' (' + results.length + ')</h3></div>' +
            renderTable([
                { label: t('zones.zone'), render: r => `<a href="#/zone/${encodeURIComponent(r.zone)}" onclick="App.navigate('zone-detail',${jsArg(r.zone)});return false">${escHtml(r.zone)}</a>` },
                { label: t('zd.name'), key: 'name' },
                { label: t('zd.type'), render: r => `<span class="badge badge-info">${escHtml(r.type)}</span>` },
                { label: t('zd.value'), key: 'value' },
                { label: t('zd.ttl'), key: 'ttl' },
            ], results) + '</div>';
    } catch (err) {
        container.innerHTML = '<div class="error-msg">' + escHtml(err.message) + '</div>';
    }
}

// --- Zone Import (BIND / PowerDNS / Microsoft DNS) ---

function showImportZoneModal() {
    openModal(t('zones.importTitle'), `
        <p class="text-sm text-muted mb-1">${t('zones.importDesc')}</p>
        <div class="form-group">
            <label>${t('zones.importFormat')}</label>
            <select id="import-format" onchange="updateImportHelp()">
                <option value="bind">BIND</option>
                <option value="powerdns">PowerDNS</option>
                <option value="msdns">Microsoft DNS</option>
            </select>
        </div>
        <div id="import-help" class="text-sm text-muted mb-1"></div>
        <div class="form-group">
            <label>${t('zones.zoneName')}</label>
            <input type="text" id="import-zone-name" placeholder="example.com">
        </div>
        <div class="form-group">
            <textarea id="import-zone-content" rows="12" style="width:100%;font-family:monospace;font-size:0.8rem" placeholder="$ORIGIN example.com.\n$TTL 3600\n..."></textarea>
        </div>
        <label class="checkbox-label mb-1"><input type="checkbox" id="import-overwrite"> ${t('zones.importOverwrite')}</label>
        <button class="btn btn-primary" onclick="importZone()">${t('zones.importBtn')}</button>
    `);
    updateImportHelp();
}

function updateImportHelp() {
    const fmt = document.getElementById('import-format')?.value;
    const helpEl = document.getElementById('import-help');
    const hints = {
        'bind': t('zones.importHintBIND'),
        'powerdns': t('zones.importHintPowerDNS'),
        'msdns': t('zones.importHintMSDNS'),
    };
    if (helpEl) helpEl.textContent = hints[fmt] || '';
}

async function importZone() {
    const zoneName = document.getElementById('import-zone-name')?.value?.trim();
    const content = document.getElementById('import-zone-content')?.value;
    const format = document.getElementById('import-format')?.value || 'bind';
    if (!zoneName || !content) return;
    const overwrite = document.getElementById('import-overwrite')?.checked ? '&overwrite=1' : '';
    try {
        await API.request('POST', '/api/zones/import-bind?zone=' + encodeURIComponent(zoneName) + '&format=' + encodeURIComponent(format) + overwrite, content);
        showToast(t('zones.importSuccess'), 'success');
        closeModal();
        renderZones();
    } catch (err) { showToast(err.message, 'error'); }
}
