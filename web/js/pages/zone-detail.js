let currentZone = null;
let currentZoneData = null;

async function renderZoneDetail(zoneFQDN) {
    currentZone = zoneFQDN;
    const el = document.getElementById('page-content');
    el.innerHTML = `<div class="page-header"><h1>${escHtml(zoneFQDN)}</h1><div class="btn-group">
        <button class="btn btn-primary" onclick="showAddRecordModal()">${t('zd.addRecord')}</button>
        <button class="btn btn-outline" onclick="exportZoneBIND()">${t('zd.exportBind')}</button>
        <button class="btn btn-outline" onclick="App.navigate('zones')">${t('common.back')}</button>
    </div></div><div id="zone-info">${t('common.loading')}</div><div id="records-list"></div><div id="ddns-section"></div>`;
    try {
        currentZoneData = await API.get('/api/zones/' + zoneAPIPath());
        renderZoneInfo();
        renderRecordsList();
        renderDDNSSection();
    } catch (err) {
        document.getElementById('zone-info').innerHTML = '<div class="error-msg">' + escHtml(err.message) + '</div>';
    }
}

function zoneAPIPath() {
    return encodeURIComponent(currentZone);
}

async function exportZoneBIND() {
    try {
        await API.download('/api/zones/' + zoneAPIPath() + '/export-bind', currentZone.replace(/\.$/, '') + '.zone');
    } catch (err) { showToast(err.message, 'error'); }
}

async function reloadZoneData() {
    currentZoneData = await API.get('/api/zones/' + zoneAPIPath());
    renderZoneInfo();
    renderRecordsList();
}

function renderZoneInfo() {
    const z = currentZoneData;
    document.getElementById('zone-info').innerHTML = `
    <div class="card-grid">
        <div class="stat-card"><div class="stat-label">${t('zd.serial')}</div><div class="stat-value">${escHtml(z.serial)}</div></div>
        <div class="stat-card"><div class="stat-label">${t('zd.defaultTTL')}</div><div class="stat-value">${escHtml(z.ttl_default)}s</div></div>
        <div class="stat-card"><div class="stat-label">${t('zd.records')}</div><div class="stat-value accent">${z.records ? z.records.length : 0}</div></div>
    </div>
    <div class="card"><div class="card-header"><h3>${t('zd.soaRecord')}</h3>
        <button class="btn btn-sm btn-outline" onclick="showEditSOAModal()">${t('common.edit')}</button>
    </div>
        <div style="font-size:0.85rem;color:var(--text-muted)">
            <div style="display:flex;gap:1rem;flex-wrap:wrap">
                <div><strong>${t('zd.mname')}</strong> <code>${escHtml(z.soa.mname)}</code></div>
                <div><strong>${t('zd.rname')}</strong> <code>${escHtml(z.soa.rname)}</code></div>
                <div><strong>${t('zd.refresh')}</strong> ${escHtml(z.soa.refresh)}s</div>
                <div><strong>${t('zd.retry')}</strong> ${escHtml(z.soa.retry)}s</div>
                <div><strong>${t('zd.expire')}</strong> ${escHtml(z.soa.expire)}s</div>
                <div><strong>${t('zd.negTTL')}</strong> ${escHtml(z.soa.negative_ttl)}s</div>
            </div>
        </div>
    </div>
    <div class="card"><div class="card-header"><h3>${t('zd.nameservers')}</h3>
        <button class="btn btn-sm btn-outline" onclick="showEditNSModal()">${t('common.edit')}</button>
    </div>
        <div>${(z.ns || []).map(n => '<code>' + escHtml(n) + '</code>').join(' ')}</div>
    </div>`;
}

function showEditSOAModal() {
    const soa = currentZoneData.soa;
    openModal(t('zd.editSOA'), `
        <form id="soa-form">
            <div class="form-row">
                <div class="form-group"><label>${t('zd.primaryNS')}</label>
                    <input type="text" id="soa-mname" value="${escHtml(soa.mname)}" required></div>
                <div class="form-group"><label>${t('zd.contact')}</label>
                    <input type="text" id="soa-rname" value="${escHtml(soa.rname)}" required></div>
            </div>
            <div class="form-row">
                <div class="form-group"><label>${t('zd.refreshSec')}</label>
                    <input type="number" id="soa-refresh" value="${escHtml(soa.refresh)}" required></div>
                <div class="form-group"><label>${t('zd.retrySec')}</label>
                    <input type="number" id="soa-retry" value="${escHtml(soa.retry)}" required></div>
            </div>
            <div class="form-row">
                <div class="form-group"><label>${t('zd.expireSec')}</label>
                    <input type="number" id="soa-expire" value="${escHtml(soa.expire)}" required></div>
                <div class="form-group"><label>${t('zd.negTTLSec')}</label>
                    <input type="number" id="soa-neg-ttl" value="${escHtml(soa.negative_ttl)}" required></div>
            </div>
            <button type="submit" class="btn btn-primary btn-block" style="margin-top:1rem">${t('zd.updateSOA')}</button>
        </form>
    `);
    document.getElementById('soa-form').addEventListener('submit', async (e) => {
        e.preventDefault();
        try {
            const updated = JSON.parse(JSON.stringify(currentZoneData));
            updated.soa = {
                mname: document.getElementById('soa-mname').value,
                rname: document.getElementById('soa-rname').value,
                refresh: parseInt(document.getElementById('soa-refresh').value),
                retry: parseInt(document.getElementById('soa-retry').value),
                expire: parseInt(document.getElementById('soa-expire').value),
                negative_ttl: parseInt(document.getElementById('soa-neg-ttl').value),
            };
            updated.serial++;
            await API.put('/api/zones/' + zoneAPIPath(), updated);
            showToast(t('zd.soaUpdated'), 'success');
            closeModal();
            currentZoneData = await API.get('/api/zones/' + zoneAPIPath());
            renderZoneInfo();
        } catch (err) { showToast(err.message, 'error'); }
    });
}

function showEditNSModal() {
    const nsList = currentZoneData.ns || [];
    openModal(t('zd.editNS'), `
        <form id="ns-form">
            <div id="ns-entries">
                ${nsList.map((ns, i) => `
                    <div class="geo-entry">
                        <input type="text" class="ns-input" value="${escHtml(ns)}" placeholder="ns1.example.com." required style="flex:1">
                        <button type="button" class="btn btn-sm btn-danger" onclick="this.parentElement.remove()">x</button>
                    </div>
                `).join('')}
            </div>
            <button type="button" class="btn btn-sm btn-outline mt-1" onclick="addNSEntry()">${t('zd.addNS')}</button>
            <button type="submit" class="btn btn-primary btn-block" style="margin-top:1rem">${t('zd.updateNS')}</button>
        </form>
    `);
    document.getElementById('ns-form').addEventListener('submit', async (e) => {
        e.preventDefault();
        const inputs = document.querySelectorAll('.ns-input');
        const newNS = Array.from(inputs).map(el => el.value.trim()).filter(Boolean);
        if (newNS.length === 0) {
            showToast(t('zd.nsRequired'), 'error');
            return;
        }
        try {
            const updated = JSON.parse(JSON.stringify(currentZoneData));
            updated.ns = newNS;
            updated.serial++;
            await API.put('/api/zones/' + zoneAPIPath(), updated);
            showToast(t('zd.nsUpdated'), 'success');
            closeModal();
            currentZoneData = await API.get('/api/zones/' + zoneAPIPath());
            renderZoneInfo();
        } catch (err) { showToast(err.message, 'error'); }
    });
}

function addNSEntry() {
    const el = document.getElementById('ns-entries');
    el.insertAdjacentHTML('beforeend', `
        <div class="geo-entry">
            <input type="text" class="ns-input" placeholder="ns.example.com." required style="flex:1">
            <button type="button" class="btn btn-sm btn-danger" onclick="this.parentElement.remove()">x</button>
        </div>
    `);
}

function renderRecordsList() {
    const records = currentZoneData.records || [];
    document.getElementById('records-list').innerHTML = '<div class="card"><div class="card-header"><h3>' + t('zd.dnsRecords') + '</h3></div>' +
        renderTable(
            [
                {label: t('zd.name'), key:'name'},
                {label: t('zd.type'), render: r => `<span class="badge badge-info">${escHtml(r.type)}</span>`},
                {label: t('zd.ttl'), render: r => escHtml(r.ttl || '-')},
                {label: t('zd.value'), render: r => formatRecordValue(r)},
                {label: t('zd.geo'), render: r => formatGeo(r.geo)},
                {label: t('common.actions'), render: (r, i) => {
                    const idx = records.indexOf(r);
                    return `<div class="btn-group">
                        <button class="btn btn-sm btn-outline" onclick="showEditRecordModal(${idx})">${t('common.edit')}</button>
                        <button class="btn btn-sm btn-danger" onclick="deleteRecord(${idx})">${t('zd.del')}</button>
                    </div>`;
                }},
            ],
            records
        ) + '</div>';
}

function formatRecordValue(r) {
    if (r.type === 'CNAME' || r.type === 'DNAME') return '<code>' + escHtml(r.value) + '</code>';
    if (!r.values) return '-';
    if (r.type === 'MX') return r.values.map(v => `${escHtml(v.preference)} ${escHtml(v.host)}`).join('<br>');
    if (r.type === 'SRV') return r.values.map(v => `${escHtml(v.priority)} ${escHtml(v.weight)} ${escHtml(v.port)} ${escHtml(v.target)}`).join('<br>');
    if (r.type === 'CAA') return r.values.map(v => `${escHtml(v.flags)} ${escHtml(v.tag)} "${escHtml(v.value)}"`).join('<br>');
    if (r.type === 'NAPTR') return r.values.map(v => `${escHtml(v.order)} ${escHtml(v.preference)} "${escHtml(v.flags)}" "${escHtml(v.service)}" "${escHtml(v.regexp)}" ${escHtml(v.replacement)}`).join('<br>');
    if (r.type === 'SSHFP') return r.values.map(v => `${escHtml(v.algorithm)} ${escHtml(v.type)} ${escHtml(v.fingerprint)}`).join('<br>');
    if (r.type === 'TLSA') return r.values.map(v => `${escHtml(v.usage)} ${escHtml(v.selector)} ${escHtml(v.matching_type)} ${escHtml(v.certificate).substring(0,32)}...`).join('<br>');
    if (r.type === 'URI') return r.values.map(v => `${escHtml(v.priority)} ${escHtml(v.weight)} ${escHtml(v.target)}`).join('<br>');
    if (r.type === 'AFSDB') return r.values.map(v => `${escHtml(v.subtype)} ${escHtml(v.hostname)}`).join('<br>');
    if (r.type === 'RP') return r.values.map(v => `${escHtml(v.mbox)} ${escHtml(v.txt)}`).join('<br>');
    if (r.type === 'HINFO') return r.values.map(v => `"${escHtml(v.cpu)}" "${escHtml(v.os)}"`).join('<br>');
    if (r.type === 'MINFO') return r.values.map(v => `${escHtml(v.rmail)} ${escHtml(v.email)}`).join('<br>');
    if (r.type === 'DNSKEY') return r.values.map(v => `${escHtml(v.flags)} ${escHtml(v.protocol)} ${escHtml(v.algorithm)}`).join('<br>');
    if (r.type === 'DS') return r.values.map(v => `${escHtml(v.key_tag)} ${escHtml(v.algorithm)} ${escHtml(v.digest_type)} ${escHtml(v.digest).substring(0,16)}...`).join('<br>');
    if (r.type === 'RRSIG') return r.values.map(v => `${escHtml(v.type_covered)} ${escHtml(v.algorithm)} ${escHtml(v.key_tag)}`).join('<br>');
    if (r.type === 'NSEC') return r.values.map(v => `${escHtml(v.next_domain)} [${escHtml((v.type_bit_map||[]).join(' '))}]`).join('<br>');
    if (r.type === 'NSEC3') return r.values.map(v => `${escHtml(v.hash_algorithm)} ${escHtml(v.flags)} ${escHtml(v.iterations)}`).join('<br>');
    if (Array.isArray(r.values)) return r.values.map(v => '<code>' + escHtml(String(v)) + '</code>').join(' ');
    return escHtml(JSON.stringify(r.values));
}

function formatGeo(geo) {
    if (!geo || Object.keys(geo).length === 0) return '<span class="text-muted">-</span>';
    return '<div class="geo-tags">' + Object.keys(geo).map(c => `<span class="geo-tag">${escHtml(c)}</span>`).join('') + '</div>';
}

function showAddRecordModal() {
    showRecordForm(t('zd.addRecordTitle'), null, -1);
}

function showEditRecordModal(idx) {
    const rec = currentZoneData.records[idx];
    showRecordForm(t('zd.editRecordTitle'), rec, idx);
}

function showRecordForm(title, rec, idx) {
    const types = ['A','AAAA','CNAME','MX','NS','TXT','SRV','PTR','CAA','DNAME','NAPTR','SSHFP','TLSA','URI','AFSDB','LOC','RP','HINFO','MINFO','MB','MG','MR','DNSKEY','DS','RRSIG','NSEC','NSEC3'];
    const isEdit = rec !== null;
    const selType = isEdit ? rec.type : 'A';

    openModal(title, `
        <form id="record-form">
            <div class="form-row">
                <div class="form-group"><label>${t('zd.nameLabel')}</label><input type="text" id="rf-name" value="${isEdit ? escHtml(rec.name) : ''}" placeholder="${t('zd.namePlaceholder')}" required></div>
                <div class="form-group"><label>${t('zd.typeLabel')}</label>
                    <select id="rf-type" onchange="updateRecordFormFields()" ${isEdit ? 'disabled' : ''}>
                        ${types.map(tp => `<option value="${tp}" ${tp===selType?'selected':''}>${tp}</option>`).join('')}
                    </select>
                </div>
                <div class="form-group"><label>${t('zd.ttlLabel')}</label><input type="number" id="rf-ttl" value="${isEdit && rec.ttl ? escHtml(rec.ttl) : ''}" placeholder="${t('zd.ttlPlaceholder')}"></div>
            </div>
            <div id="rf-fields"></div>
            <div class="card" style="margin-top:1rem">
                <div class="card-header"><h3>${t('zd.geoDNS')}</h3>
                    <button type="button" class="btn btn-sm btn-outline" onclick="addGeoEntry()">${t('zd.addCountry')}</button>
                </div>
                <div id="rf-geo"></div>
            </div>
            <button type="submit" class="btn btn-primary btn-block" style="margin-top:1rem">${isEdit ? t('zd.updateBtn') : t('zd.addBtn')}</button>
        </form>
    `);

    updateRecordFormFields(isEdit ? rec : null);
    if (isEdit && rec.geo) {
        for (const [country, values] of Object.entries(rec.geo)) {
            addGeoEntry(country, Array.isArray(values) ? values.join(', ') : JSON.stringify(values));
        }
    }

    document.getElementById('record-form').addEventListener('submit', async (e) => {
        e.preventDefault();
        try {
            const record = buildRecordFromForm();
            if (idx >= 0) {
                await API.put(`/api/zones/${zoneAPIPath()}/records/${idx}`, record);
                showToast(t('zd.recordUpdated'), 'success');
            } else {
                await API.post(`/api/zones/${zoneAPIPath()}/records`, record);
                showToast(t('zd.recordAdded'), 'success');
            }
            closeModal();
            await reloadZoneData();
        } catch (err) { showToast(err.message, 'error'); }
    });
}

function updateRecordFormFields(rec) {
    const type = document.getElementById('rf-type').value;
    const container = document.getElementById('rf-fields');
    let html = '';

    if (type === 'CNAME') {
        html = `<div class="form-group"><label>${t('zd.target')}</label><input type="text" id="rf-value" value="${rec && rec.value ? escHtml(rec.value) : ''}" placeholder="target.example.com." required></div>`;
    } else if (type === 'A' || type === 'AAAA') {
        const vals = rec && rec.values ? (Array.isArray(rec.values) ? rec.values.join(', ') : '') : '';
        html = `<div class="form-group"><label>${type === 'A' ? t('zd.ipv4Addrs') : t('zd.ipv6Addrs')}</label><input type="text" id="rf-values" value="${escHtml(vals)}" placeholder="${type==='A'?'1.2.3.4, 5.6.7.8':'2001:db8::1'}" required></div>`;
    } else if (type === 'TXT') {
        const vals = rec && rec.values ? (Array.isArray(rec.values) ? rec.values.join('\n') : '') : '';
        html = `<div class="form-group"><label>${t('zd.txtValues')}</label><textarea id="rf-values" rows="3" placeholder="v=spf1 include:..." required>${escHtml(vals)}</textarea></div>`;
    } else if (type === 'NS') {
        const vals = rec && rec.values ? (Array.isArray(rec.values) ? rec.values.join(', ') : '') : '';
        html = `<div class="form-group"><label>${t('zd.nsValues')}</label><input type="text" id="rf-values" value="${escHtml(vals)}" required></div>`;
    } else if (type === 'PTR') {
        const vals = rec && rec.values ? (Array.isArray(rec.values) ? rec.values.join(', ') : '') : '';
        const isReverse = currentZone && (currentZone.endsWith('.in-addr.arpa.') || currentZone.endsWith('.ip6.arpa.'));
        html = '';
        if (isReverse && !rec) {
            html += `<div class="form-group"><label>${t('zd.ptrIPHelper')}</label>
                <input type="text" id="rf-ptr-ip" placeholder="192.168.1.10" oninput="autoPTRName(this.value)">
                <small class="text-muted">${t('zd.ptrIPHelperDesc')}</small></div>`;
        }
        html += `<div class="form-group"><label>${t('zd.ptrTarget')}</label><input type="text" id="rf-values" value="${escHtml(vals)}" placeholder="host.example.com." required></div>`;
    } else if (type === 'MX') {
        const mxVals = rec && rec.values ? rec.values : [{ preference: 10, host: '' }];
        html = '<div id="mx-entries">';
        for (const mx of mxVals) {
            html += `<div class="form-row"><div class="form-group"><label>${t('zd.preference')}</label><input type="number" class="mx-pref" value="${mx.preference || 10}"></div>
                <div class="form-group"><label>${t('zd.host')}</label><input type="text" class="mx-host" value="${escHtml(mx.host || '')}" placeholder="mail.example.com."></div></div>`;
        }
        html += '</div><button type="button" class="btn btn-sm btn-outline mt-1" onclick="addMXEntry()">' + t('zd.addMX') + '</button>';
    } else if (type === 'SRV') {
        const srvVals = rec && rec.values ? rec.values : [{ priority: 10, weight: 5, port: 0, target: '' }];
        html = '<div id="srv-entries">';
        for (const s of srvVals) {
            html += `<div class="form-row">
                <div class="form-group"><label>${t('zd.priority')}</label><input type="number" class="srv-prio" value="${s.priority || 10}"></div>
                <div class="form-group"><label>${t('zd.weight')}</label><input type="number" class="srv-weight" value="${s.weight || 5}"></div>
                <div class="form-group"><label>${t('zd.port')}</label><input type="number" class="srv-port" value="${s.port || 0}"></div>
                <div class="form-group"><label>${t('zd.target')}</label><input type="text" class="srv-target" value="${escHtml(s.target || '')}"></div>
            </div>`;
        }
        html += '</div><button type="button" class="btn btn-sm btn-outline mt-1" onclick="addSRVEntry()">' + t('zd.addSRV') + '</button>';
    } else if (type === 'DNAME') {
        html = `<div class="form-group"><label>${t('zd.target')}</label><input type="text" id="rf-value" value="${rec && rec.value ? escHtml(rec.value) : ''}" placeholder="target.example.com." required></div>`;
    } else if (type === 'CAA') {
        const caaVals = rec && rec.values ? rec.values : [{ flags: 0, tag: 'issue', value: '' }];
        html = '<div id="caa-entries">';
        for (const c of caaVals) {
            html += `<div class="form-row">
                <div class="form-group"><label>${t('zd.caaFlags')}</label><select class="caa-flags"><option value="0" ${c.flags==0?'selected':''}>0</option><option value="128" ${c.flags==128?'selected':''}>128 (critical)</option></select></div>
                <div class="form-group"><label>${t('zd.caaTag')}</label><select class="caa-tag"><option value="issue" ${c.tag==='issue'?'selected':''}>issue</option><option value="issuewild" ${c.tag==='issuewild'?'selected':''}>issuewild</option><option value="iodef" ${c.tag==='iodef'?'selected':''}>iodef</option></select></div>
                <div class="form-group" style="flex:2"><label>${t('zd.value')}</label><input type="text" class="caa-value" value="${escHtml(c.value||'')}" placeholder="letsencrypt.org"></div>
            </div>`;
        }
        html += '</div><button type="button" class="btn btn-sm btn-outline mt-1" onclick="addCAAEntry()">' + t('zd.addCAA') + '</button>';
    } else if (type === 'NAPTR') {
        const vals = rec && rec.values ? rec.values : [{ order: 100, preference: 10, flags: '', service: '', regexp: '', replacement: '' }];
        html = '<div id="naptr-entries">';
        for (const n of vals) {
            html += `<div class="form-row">
                <div class="form-group"><label>${t('zd.naptrOrder')}</label><input type="number" class="naptr-order" value="${n.order||100}"></div>
                <div class="form-group"><label>${t('zd.preference')}</label><input type="number" class="naptr-pref" value="${n.preference||10}"></div>
                <div class="form-group"><label>${t('zd.naptrFlags')}</label><input type="text" class="naptr-flags" value="${escHtml(n.flags||'')}" placeholder="U"></div>
            </div><div class="form-row">
                <div class="form-group"><label>${t('zd.naptrService')}</label><input type="text" class="naptr-service" value="${escHtml(n.service||'')}" placeholder="E2U+sip"></div>
                <div class="form-group"><label>${t('zd.naptrRegexp')}</label><input type="text" class="naptr-regexp" value="${escHtml(n.regexp||'')}"></div>
                <div class="form-group"><label>${t('zd.naptrReplacement')}</label><input type="text" class="naptr-replacement" value="${escHtml(n.replacement||'')}" placeholder="."></div>
            </div>`;
        }
        html += '</div><button type="button" class="btn btn-sm btn-outline mt-1" onclick="addNAPTREntry()">' + t('zd.addNAPTR') + '</button>';
    } else if (type === 'SSHFP') {
        const vals = rec && rec.values ? rec.values : [{ algorithm: 1, type: 1, fingerprint: '' }];
        html = '<div id="sshfp-entries">';
        for (const s of vals) {
            html += `<div class="form-row">
                <div class="form-group"><label>${t('zd.sshfpAlgo')}</label><select class="sshfp-algo"><option value="1" ${s.algorithm==1?'selected':''}>1 (RSA)</option><option value="2" ${s.algorithm==2?'selected':''}>2 (DSA)</option><option value="3" ${s.algorithm==3?'selected':''}>3 (ECDSA)</option><option value="4" ${s.algorithm==4?'selected':''}>4 (Ed25519)</option></select></div>
                <div class="form-group"><label>${t('zd.sshfpType')}</label><select class="sshfp-type"><option value="1" ${s.type==1?'selected':''}>1 (SHA-1)</option><option value="2" ${s.type==2?'selected':''}>2 (SHA-256)</option></select></div>
                <div class="form-group" style="flex:2"><label>${t('zd.sshfpFingerprint')}</label><input type="text" class="sshfp-fp" value="${escHtml(s.fingerprint||'')}"></div>
            </div>`;
        }
        html += '</div><button type="button" class="btn btn-sm btn-outline mt-1" onclick="addSSHFPEntry()">' + t('zd.addSSHFP') + '</button>';
    } else if (type === 'TLSA') {
        const vals = rec && rec.values ? rec.values : [{ usage: 3, selector: 1, matching_type: 1, certificate: '' }];
        html = '<div id="tlsa-entries">';
        for (const t2 of vals) {
            html += `<div class="form-row">
                <div class="form-group"><label>${t('zd.tlsaUsage')}</label><select class="tlsa-usage"><option value="0" ${t2.usage==0?'selected':''}>0 (PKIX-TA)</option><option value="1" ${t2.usage==1?'selected':''}>1 (PKIX-EE)</option><option value="2" ${t2.usage==2?'selected':''}>2 (DANE-TA)</option><option value="3" ${t2.usage==3?'selected':''}>3 (DANE-EE)</option></select></div>
                <div class="form-group"><label>${t('zd.tlsaSelector')}</label><select class="tlsa-selector"><option value="0" ${t2.selector==0?'selected':''}>0 (Full cert)</option><option value="1" ${t2.selector==1?'selected':''}>1 (SubjectPKI)</option></select></div>
                <div class="form-group"><label>${t('zd.tlsaMatchType')}</label><select class="tlsa-match"><option value="0" ${t2.matching_type==0?'selected':''}>0 (Full)</option><option value="1" ${t2.matching_type==1?'selected':''}>1 (SHA-256)</option><option value="2" ${t2.matching_type==2?'selected':''}>2 (SHA-512)</option></select></div>
            </div>
            <div class="form-group"><label>${t('zd.tlsaCert')}</label><input type="text" class="tlsa-cert" value="${escHtml(t2.certificate||'')}" placeholder="SHA-256 hash"></div>`;
        }
        html += '</div><button type="button" class="btn btn-sm btn-outline mt-1" onclick="addTLSAEntry()">' + t('zd.addTLSA') + '</button>';
    } else if (type === 'URI') {
        const vals = rec && rec.values ? rec.values : [{ priority: 10, weight: 1, target: '' }];
        html = '<div id="uri-entries">';
        for (const u of vals) {
            html += `<div class="form-row">
                <div class="form-group"><label>${t('zd.priority')}</label><input type="number" class="uri-prio" value="${u.priority||10}"></div>
                <div class="form-group"><label>${t('zd.weight')}</label><input type="number" class="uri-weight" value="${u.weight||1}"></div>
                <div class="form-group" style="flex:2"><label>${t('zd.target')}</label><input type="text" class="uri-target" value="${escHtml(u.target||'')}" placeholder="https://example.com"></div>
            </div>`;
        }
        html += '</div><button type="button" class="btn btn-sm btn-outline mt-1" onclick="addURIEntry()">' + t('zd.addURI') + '</button>';
    } else if (type === 'AFSDB') {
        const vals = rec && rec.values ? rec.values : [{ subtype: 1, hostname: '' }];
        html = '<div id="afsdb-entries">';
        for (const a of vals) {
            html += `<div class="form-row">
                <div class="form-group"><label>${t('zd.afsubtype')}</label><select class="afsdb-sub"><option value="1" ${a.subtype==1?'selected':''}>1 (AFS)</option><option value="2" ${a.subtype==2?'selected':''}>2 (DCE)</option></select></div>
                <div class="form-group" style="flex:2"><label>${t('zd.host')}</label><input type="text" class="afsdb-host" value="${escHtml(a.hostname||'')}" placeholder="afs.example.com."></div>
            </div>`;
        }
        html += '</div><button type="button" class="btn btn-sm btn-outline mt-1" onclick="addAFSDBEntry()">' + t('zd.addAFSDB') + '</button>';
    } else if (type === 'LOC') {
        const vals = rec && rec.values ? (Array.isArray(rec.values) ? rec.values.join('\n') : '') : '';
        html = `<div class="form-group"><label>${t('zd.locValues')}</label><textarea id="rf-values" rows="3" placeholder="52 22 23.000 N 4 53 32.000 E -2.00m 0.00m 10000m 10m">${escHtml(vals)}</textarea><small class="text-muted">${t('zd.locHelp')}</small></div>`;
    } else if (type === 'RP') {
        const vals = rec && rec.values ? rec.values : [{ mbox: '', txt: '' }];
        html = '<div id="rp-entries">';
        for (const r2 of vals) {
            html += `<div class="form-row">
                <div class="form-group"><label>${t('zd.rpMbox')}</label><input type="text" class="rp-mbox" value="${escHtml(r2.mbox||'')}" placeholder="admin.example.com."></div>
                <div class="form-group"><label>${t('zd.rpTxt')}</label><input type="text" class="rp-txt" value="${escHtml(r2.txt||'')}" placeholder="info.example.com."></div>
            </div>`;
        }
        html += '</div><button type="button" class="btn btn-sm btn-outline mt-1" onclick="addRPEntry()">' + t('zd.addRP') + '</button>';
    } else if (type === 'HINFO') {
        const vals = rec && rec.values ? rec.values : [{ cpu: '', os: '' }];
        html = '<div id="hinfo-entries">';
        for (const h of vals) {
            html += `<div class="form-row">
                <div class="form-group"><label>${t('zd.hinfoCPU')}</label><input type="text" class="hinfo-cpu" value="${escHtml(h.cpu||'')}" placeholder="Intel"></div>
                <div class="form-group"><label>${t('zd.hinfoOS')}</label><input type="text" class="hinfo-os" value="${escHtml(h.os||'')}" placeholder="Linux"></div>
            </div>`;
        }
        html += '</div><button type="button" class="btn btn-sm btn-outline mt-1" onclick="addHINFOEntry()">' + t('zd.addHINFO') + '</button>';
    } else if (type === 'MINFO') {
        const vals = rec && rec.values ? rec.values : [{ rmail: '', email: '' }];
        html = '<div id="minfo-entries">';
        for (const m of vals) {
            html += `<div class="form-row">
                <div class="form-group"><label>${t('zd.minfoRMail')}</label><input type="text" class="minfo-rmail" value="${escHtml(m.rmail||'')}" placeholder="errors.example.com."></div>
                <div class="form-group"><label>${t('zd.minfoEmail')}</label><input type="text" class="minfo-email" value="${escHtml(m.email||'')}" placeholder="admin.example.com."></div>
            </div>`;
        }
        html += '</div><button type="button" class="btn btn-sm btn-outline mt-1" onclick="addMINFOEntry()">' + t('zd.addMINFO') + '</button>';
    } else if (type === 'MB' || type === 'MG' || type === 'MR') {
        const vals = rec && rec.values ? (Array.isArray(rec.values) ? rec.values.join(', ') : '') : '';
        html = `<div class="form-group"><label>${type} ${t('zd.domainList')}</label><input type="text" id="rf-values" value="${escHtml(vals)}" placeholder="host.example.com." required></div>`;
    } else if (type === 'DNSKEY' || type === 'DS' || type === 'RRSIG' || type === 'NSEC' || type === 'NSEC3') {
        const vals = rec && rec.values ? JSON.stringify(rec.values, null, 2) : '[]';
        html = `<div class="form-group"><label>${type} ${t('zd.jsonData')}</label><textarea id="rf-values-json" rows="6" placeholder='${t('zd.dnssecJsonHelp')}'>${escHtml(vals)}</textarea><small class="text-muted">${t('zd.dnssecHelp')}</small></div>`;
    }

    container.innerHTML = html;
}

function addMXEntry() {
    const el = document.getElementById('mx-entries');
    el.insertAdjacentHTML('beforeend', `<div class="form-row"><div class="form-group"><label>${t('zd.preference')}</label><input type="number" class="mx-pref" value="20"></div>
        <div class="form-group"><label>${t('zd.host')}</label><input type="text" class="mx-host" placeholder="mail2.example.com."></div></div>`);
}

function addSRVEntry() {
    const el = document.getElementById('srv-entries');
    el.insertAdjacentHTML('beforeend', `<div class="form-row">
        <div class="form-group"><label>${t('zd.priority')}</label><input type="number" class="srv-prio" value="10"></div>
        <div class="form-group"><label>${t('zd.weight')}</label><input type="number" class="srv-weight" value="5"></div>
        <div class="form-group"><label>${t('zd.port')}</label><input type="number" class="srv-port" value="0"></div>
        <div class="form-group"><label>${t('zd.target')}</label><input type="text" class="srv-target"></div>
    </div>`);
}

function addCAAEntry() {
    const el = document.getElementById('caa-entries');
    el.insertAdjacentHTML('beforeend', `<div class="form-row">
        <div class="form-group"><label>${t('zd.caaFlags')}</label><select class="caa-flags"><option value="0" selected>0</option><option value="128">128 (critical)</option></select></div>
        <div class="form-group"><label>${t('zd.caaTag')}</label><select class="caa-tag"><option value="issue" selected>issue</option><option value="issuewild">issuewild</option><option value="iodef">iodef</option></select></div>
        <div class="form-group" style="flex:2"><label>${t('zd.value')}</label><input type="text" class="caa-value" placeholder="letsencrypt.org"></div>
    </div>`);
}

function addNAPTREntry() {
    const el = document.getElementById('naptr-entries');
    el.insertAdjacentHTML('beforeend', `<div class="form-row">
        <div class="form-group"><label>${t('zd.naptrOrder')}</label><input type="number" class="naptr-order" value="100"></div>
        <div class="form-group"><label>${t('zd.preference')}</label><input type="number" class="naptr-pref" value="10"></div>
        <div class="form-group"><label>${t('zd.naptrFlags')}</label><input type="text" class="naptr-flags" placeholder="U"></div>
    </div><div class="form-row">
        <div class="form-group"><label>${t('zd.naptrService')}</label><input type="text" class="naptr-service" placeholder="E2U+sip"></div>
        <div class="form-group"><label>${t('zd.naptrRegexp')}</label><input type="text" class="naptr-regexp"></div>
        <div class="form-group"><label>${t('zd.naptrReplacement')}</label><input type="text" class="naptr-replacement" placeholder="."></div>
    </div>`);
}

function addSSHFPEntry() {
    const el = document.getElementById('sshfp-entries');
    el.insertAdjacentHTML('beforeend', `<div class="form-row">
        <div class="form-group"><label>${t('zd.sshfpAlgo')}</label><select class="sshfp-algo"><option value="1">1 (RSA)</option><option value="2">2 (DSA)</option><option value="3">3 (ECDSA)</option><option value="4" selected>4 (Ed25519)</option></select></div>
        <div class="form-group"><label>${t('zd.sshfpType')}</label><select class="sshfp-type"><option value="1">1 (SHA-1)</option><option value="2" selected>2 (SHA-256)</option></select></div>
        <div class="form-group" style="flex:2"><label>${t('zd.sshfpFingerprint')}</label><input type="text" class="sshfp-fp"></div>
    </div>`);
}

function addTLSAEntry() {
    const el = document.getElementById('tlsa-entries');
    el.insertAdjacentHTML('beforeend', `<div class="form-row">
        <div class="form-group"><label>${t('zd.tlsaUsage')}</label><select class="tlsa-usage"><option value="0">0 (PKIX-TA)</option><option value="1">1 (PKIX-EE)</option><option value="2">2 (DANE-TA)</option><option value="3" selected>3 (DANE-EE)</option></select></div>
        <div class="form-group"><label>${t('zd.tlsaSelector')}</label><select class="tlsa-selector"><option value="0">0 (Full cert)</option><option value="1" selected>1 (SubjectPKI)</option></select></div>
        <div class="form-group"><label>${t('zd.tlsaMatchType')}</label><select class="tlsa-match"><option value="0">0 (Full)</option><option value="1" selected>1 (SHA-256)</option><option value="2">2 (SHA-512)</option></select></div>
    </div>
    <div class="form-group"><label>${t('zd.tlsaCert')}</label><input type="text" class="tlsa-cert" placeholder="SHA-256 hash"></div>`);
}

function addURIEntry() {
    const el = document.getElementById('uri-entries');
    el.insertAdjacentHTML('beforeend', `<div class="form-row">
        <div class="form-group"><label>${t('zd.priority')}</label><input type="number" class="uri-prio" value="10"></div>
        <div class="form-group"><label>${t('zd.weight')}</label><input type="number" class="uri-weight" value="1"></div>
        <div class="form-group" style="flex:2"><label>${t('zd.target')}</label><input type="text" class="uri-target" placeholder="https://example.com"></div>
    </div>`);
}

function addAFSDBEntry() {
    const el = document.getElementById('afsdb-entries');
    el.insertAdjacentHTML('beforeend', `<div class="form-row">
        <div class="form-group"><label>${t('zd.afsubtype')}</label><select class="afsdb-sub"><option value="1" selected>1 (AFS)</option><option value="2">2 (DCE)</option></select></div>
        <div class="form-group" style="flex:2"><label>${t('zd.host')}</label><input type="text" class="afsdb-host" placeholder="afs.example.com."></div>
    </div>`);
}

function addRPEntry() {
    const el = document.getElementById('rp-entries');
    el.insertAdjacentHTML('beforeend', `<div class="form-row">
        <div class="form-group"><label>${t('zd.rpMbox')}</label><input type="text" class="rp-mbox" placeholder="admin.example.com."></div>
        <div class="form-group"><label>${t('zd.rpTxt')}</label><input type="text" class="rp-txt" placeholder="info.example.com."></div>
    </div>`);
}

function addHINFOEntry() {
    const el = document.getElementById('hinfo-entries');
    el.insertAdjacentHTML('beforeend', `<div class="form-row">
        <div class="form-group"><label>${t('zd.hinfoCPU')}</label><input type="text" class="hinfo-cpu" placeholder="Intel"></div>
        <div class="form-group"><label>${t('zd.hinfoOS')}</label><input type="text" class="hinfo-os" placeholder="Linux"></div>
    </div>`);
}

function addMINFOEntry() {
    const el = document.getElementById('minfo-entries');
    el.insertAdjacentHTML('beforeend', `<div class="form-row">
        <div class="form-group"><label>${t('zd.minfoRMail')}</label><input type="text" class="minfo-rmail" placeholder="errors.example.com."></div>
        <div class="form-group"><label>${t('zd.minfoEmail')}</label><input type="text" class="minfo-email" placeholder="admin.example.com."></div>
    </div>`);
}

const GEO_COUNTRIES = [
    'default','AD','AE','AF','AG','AL','AM','AO','AR','AT','AU','AZ','BA','BB','BD','BE','BF','BG','BH','BI','BJ','BN','BO','BR','BS','BT','BW','BY','BZ',
    'CA','CD','CF','CG','CH','CI','CL','CM','CN','CO','CR','CU','CV','CY','CZ','DE','DJ','DK','DM','DO','DZ','EC','EE','EG','ER','ES','ET',
    'FI','FJ','FR','GA','GB','GD','GE','GH','GM','GN','GQ','GR','GT','GW','GY','HK','HN','HR','HT','HU','ID','IE','IL','IN','IQ','IR','IS','IT',
    'JM','JO','JP','KE','KG','KH','KI','KM','KN','KP','KR','KW','KZ','LA','LB','LC','LI','LK','LR','LS','LT','LU','LV','LY',
    'MA','MC','MD','ME','MG','MK','ML','MM','MN','MO','MR','MT','MU','MV','MW','MX','MY','MZ','NA','NE','NG','NI','NL','NO','NP','NR','NZ',
    'OM','PA','PE','PG','PH','PK','PL','PT','PW','PY','QA','RO','RS','RU','RW','SA','SB','SC','SD','SE','SG','SI','SK','SL','SM','SN','SO','SR','SS','ST','SV','SY','SZ',
    'TD','TG','TH','TJ','TL','TM','TN','TO','TR','TT','TV','TW','TZ','UA','UG','US','UY','UZ','VA','VC','VE','VN','VU','WS','YE','ZA','ZM','ZW'
];

function buildCountrySelect(selected) {
    const sel = selected ? selected.toUpperCase() : '';
    return '<select class="geo-country" style="width:100%">' +
        '<option value="">' + t('zd.selectCountry') + '</option>' +
        GEO_COUNTRIES.map(c => `<option value="${escHtml(c)}" ${c===sel?'selected':''}>${escHtml(c)}</option>`).join('') +
        '</select>';
}

function addGeoEntry(country, values) {
    const el = document.getElementById('rf-geo');
    el.insertAdjacentHTML('beforeend', `<div class="geo-entry-row" style="margin-bottom:0.8rem;border:1px solid var(--border);border-radius:var(--radius);padding:0.8rem">
        <div class="form-row">
            <div class="form-group" style="flex:1;margin-bottom:0">
                <label>${t('zd.geoCountry')}</label>
                ${buildCountrySelect(country)}
            </div>
            <div class="form-group" style="flex:2;margin-bottom:0">
                <label>${t('zd.geoValues')}</label>
                <input type="text" class="geo-values" value="${escHtml(values||'')}" placeholder="1.2.3.4, 5.6.7.8">
            </div>
            <div style="display:flex;align-items:flex-end;padding-bottom:0.1rem">
                <button type="button" class="btn btn-sm btn-danger" onclick="this.closest('.geo-entry-row').remove()">x</button>
            </div>
        </div>
    </div>`);
}

function buildRecordFromForm() {
    const type = document.getElementById('rf-type').value;
    const name = document.getElementById('rf-name').value;
    const ttlStr = document.getElementById('rf-ttl').value;

    const record = { name, type };
    if (ttlStr) record.ttl = parseInt(ttlStr);

    if (type === 'CNAME') {
        record.value = document.getElementById('rf-value').value;
    } else if (type === 'A' || type === 'AAAA' || type === 'NS' || type === 'PTR') {
        record.values = document.getElementById('rf-values').value.split(',').map(s => s.trim()).filter(Boolean);
    } else if (type === 'TXT') {
        record.values = document.getElementById('rf-values').value.split('\n').map(s => s.trim()).filter(Boolean);
    } else if (type === 'MX') {
        const prefs = document.querySelectorAll('.mx-pref');
        const hosts = document.querySelectorAll('.mx-host');
        record.values = [];
        for (let i = 0; i < prefs.length; i++) {
            record.values.push({ preference: parseInt(prefs[i].value), host: hosts[i].value });
        }
    } else if (type === 'SRV') {
        const prios = document.querySelectorAll('.srv-prio');
        const weights = document.querySelectorAll('.srv-weight');
        const ports = document.querySelectorAll('.srv-port');
        const targets = document.querySelectorAll('.srv-target');
        record.values = [];
        for (let i = 0; i < prios.length; i++) {
            record.values.push({
                priority: parseInt(prios[i].value), weight: parseInt(weights[i].value),
                port: parseInt(ports[i].value), target: targets[i].value,
            });
        }
    } else if (type === 'DNAME') {
        record.value = document.getElementById('rf-value').value;
    } else if (type === 'CAA') {
        const flags = document.querySelectorAll('.caa-flags');
        const tags = document.querySelectorAll('.caa-tag');
        const vals = document.querySelectorAll('.caa-value');
        record.values = [];
        for (let i = 0; i < flags.length; i++) {
            record.values.push({ flags: parseInt(flags[i].value), tag: tags[i].value, value: vals[i].value });
        }
    } else if (type === 'NAPTR') {
        const orders = document.querySelectorAll('.naptr-order');
        const prefs = document.querySelectorAll('.naptr-pref');
        const flags = document.querySelectorAll('.naptr-flags');
        const svcs = document.querySelectorAll('.naptr-service');
        const regexps = document.querySelectorAll('.naptr-regexp');
        const repls = document.querySelectorAll('.naptr-replacement');
        record.values = [];
        for (let i = 0; i < orders.length; i++) {
            record.values.push({
                order: parseInt(orders[i].value), preference: parseInt(prefs[i].value),
                flags: flags[i].value, service: svcs[i].value,
                regexp: regexps[i].value, replacement: repls[i].value,
            });
        }
    } else if (type === 'SSHFP') {
        const algos = document.querySelectorAll('.sshfp-algo');
        const types2 = document.querySelectorAll('.sshfp-type');
        const fps = document.querySelectorAll('.sshfp-fp');
        record.values = [];
        for (let i = 0; i < algos.length; i++) {
            record.values.push({ algorithm: parseInt(algos[i].value), type: parseInt(types2[i].value), fingerprint: fps[i].value });
        }
    } else if (type === 'TLSA') {
        const usages = document.querySelectorAll('.tlsa-usage');
        const sels = document.querySelectorAll('.tlsa-selector');
        const matches = document.querySelectorAll('.tlsa-match');
        const certs = document.querySelectorAll('.tlsa-cert');
        record.values = [];
        for (let i = 0; i < usages.length; i++) {
            record.values.push({ usage: parseInt(usages[i].value), selector: parseInt(sels[i].value), matching_type: parseInt(matches[i].value), certificate: certs[i].value });
        }
    } else if (type === 'URI') {
        const prios = document.querySelectorAll('.uri-prio');
        const weights = document.querySelectorAll('.uri-weight');
        const targets = document.querySelectorAll('.uri-target');
        record.values = [];
        for (let i = 0; i < prios.length; i++) {
            record.values.push({ priority: parseInt(prios[i].value), weight: parseInt(weights[i].value), target: targets[i].value });
        }
    } else if (type === 'AFSDB') {
        const subs = document.querySelectorAll('.afsdb-sub');
        const hosts = document.querySelectorAll('.afsdb-host');
        record.values = [];
        for (let i = 0; i < subs.length; i++) {
            record.values.push({ subtype: parseInt(subs[i].value), hostname: hosts[i].value });
        }
    } else if (type === 'LOC') {
        record.values = document.getElementById('rf-values').value.split('\n').map(s => s.trim()).filter(Boolean);
    } else if (type === 'RP') {
        const mboxes = document.querySelectorAll('.rp-mbox');
        const txts = document.querySelectorAll('.rp-txt');
        record.values = [];
        for (let i = 0; i < mboxes.length; i++) {
            record.values.push({ mbox: mboxes[i].value, txt: txts[i].value });
        }
    } else if (type === 'HINFO') {
        const cpus = document.querySelectorAll('.hinfo-cpu');
        const oss = document.querySelectorAll('.hinfo-os');
        record.values = [];
        for (let i = 0; i < cpus.length; i++) {
            record.values.push({ cpu: cpus[i].value, os: oss[i].value });
        }
    } else if (type === 'MINFO') {
        const rmails = document.querySelectorAll('.minfo-rmail');
        const emails = document.querySelectorAll('.minfo-email');
        record.values = [];
        for (let i = 0; i < rmails.length; i++) {
            record.values.push({ rmail: rmails[i].value, email: emails[i].value });
        }
    } else if (type === 'MB' || type === 'MG' || type === 'MR') {
        record.values = document.getElementById('rf-values').value.split(',').map(s => s.trim()).filter(Boolean);
    } else if (type === 'DNSKEY' || type === 'DS' || type === 'RRSIG' || type === 'NSEC' || type === 'NSEC3') {
        try { record.values = JSON.parse(document.getElementById('rf-values-json').value); } catch(e) { showToast('Invalid JSON', 'error'); throw e; }
    }

    // Geo entries
    const geoCountries = document.querySelectorAll('.geo-country');
    const geoValues = document.querySelectorAll('.geo-values');
    if (geoCountries.length > 0) {
        const geo = {};
        for (let i = 0; i < geoCountries.length; i++) {
            const country = geoCountries[i].value.trim().toUpperCase();
            const vals = geoValues[i].value.trim();
            if (country && vals) {
                if (type === 'MX' || type === 'SRV') {
                    try { geo[country] = JSON.parse(vals); } catch(e) { geo[country] = vals.split(',').map(s => s.trim()); }
                } else {
                    geo[country] = vals.split(',').map(s => s.trim()).filter(Boolean);
                }
            }
        }
        if (Object.keys(geo).length > 0) record.geo = geo;
    }

    return record;
}

async function deleteRecord(idx) {
    if (!confirm(t('zd.deleteRecordConfirm'))) return;
    try {
        await API.del(`/api/zones/${zoneAPIPath()}/records/${idx}`);
        showToast(t('zd.recordDeleted'), 'success');
        await reloadZoneData();
    } catch (err) { showToast(err.message, 'error'); }
}

// Auto-fill PTR record name from IP address
function autoPTRName(ip) {
    const nameInput = document.getElementById('rf-name');
    if (!nameInput || !currentZone) return;
    ip = ip.trim();
    if (!ip) return;

    if (currentZone.endsWith('.in-addr.arpa.')) {
        // IPv4: extract the host part relative to the zone
        // Zone: 1.168.192.in-addr.arpa. → prefix octets: 192.168.1
        const zoneParts = currentZone.replace('.in-addr.arpa.', '').split('.').reverse();
        const ipParts = ip.split('.');
        if (ipParts.length === 4) {
            // Check that IP matches the zone prefix
            let match = true;
            for (let i = 0; i < zoneParts.length; i++) {
                if (ipParts[i] !== zoneParts[i]) { match = false; break; }
            }
            if (match) {
                const hostParts = ipParts.slice(zoneParts.length).reverse();
                nameInput.value = hostParts.join('.');
            }
        }
    }
}

// --- DDNS per-zone ---

async function renderDDNSSection() {
    const el = document.getElementById('ddns-section');
    if (!el) return;
    try {
        const allKeys = await API.get('/api/ddns/keys').catch(() => []);
        // Filter keys belonging to this zone
        const zoneNoDot = currentZone.replace(/\.$/, '');
        const zoneKeys = (allKeys || []).filter(k => {
            const h = k.hostname || '';
            return h === zoneNoDot || h.endsWith('.' + zoneNoDot);
        });

        let html = `<div class="card"><div class="card-header"><h3>${t('settings.ddns')}</h3>
            <button class="btn btn-outline btn-sm" onclick="addZoneDDNSKeyModal()">${t('settings.ddnsAddKey')}</button></div>
            <p class="text-sm text-muted mb-1">${t('settings.ddnsDesc')}</p>`;

        if (zoneKeys.length > 0) {
            html += renderTable([
                { label: t('settings.ddnsHostname'), key: 'hostname' },
                { label: t('settings.ddnsTTL'), key: 'ttl' },
                { label: t('settings.ddnsKey'), render: r => `<code style="font-size:0.75rem" title="${escHtml(t('settings.ddnsKeyHidden'))}">${escHtml(r.key || '')}</code>` },
                { label: t('common.actions'), render: r => `<div class="btn-group">
                    <button class="btn btn-outline btn-sm" onclick="copyDDNSUrl(null, ${jsArg(r.hostname)})">${t('settings.ddnsCopyUrl')}</button>
                    <button class="btn btn-danger btn-sm" onclick="deleteZoneDDNSKey(${jsArg(r.id)})">${t('common.delete')}</button>
                </div>` },
            ], zoneKeys);
            html += `<p class="text-sm text-muted mt-1">${t('settings.ddnsKeyHidden')}</p>`;
        } else {
            html += `<div class="empty-state"><p>${t('common.noData')}</p></div>`;
        }
        html += '</div>';
        el.innerHTML = html;
    } catch (err) {
        el.innerHTML = '';
    }
}

function addZoneDDNSKeyModal() {
    const zoneNoDot = currentZone.replace(/\.$/, '');
    openModal(t('settings.ddnsAddKey'), `
        <div class="form-group"><label>${t('settings.ddnsHostname')}</label>
            <div style="display:flex;align-items:center;gap:0.3rem">
                <input type="text" id="ddns-subdomain" placeholder="home" style="flex:1">
                <span class="text-muted">.${escHtml(zoneNoDot)}</span>
            </div></div>
        <div class="form-group"><label>${t('settings.ddnsTTL')}</label>
            <input type="number" id="ddns-ttl" value="60" min="30" max="86400"></div>
        <button class="btn btn-primary" onclick="saveZoneDDNSKey()">${t('common.save')}</button>
    `);
}

async function saveZoneDDNSKey() {
    const subdomain = document.getElementById('ddns-subdomain')?.value?.trim();
    const zoneNoDot = currentZone.replace(/\.$/, '');
    const hostname = subdomain ? subdomain + '.' + zoneNoDot : zoneNoDot;
    const ttl = parseInt(document.getElementById('ddns-ttl')?.value) || 60;
    try {
        const data = await API.post('/api/ddns/keys', { hostname, ttl });
        const key = data.key || '';
        const updateUrl = ddnsURL(key, hostname);
        closeModal();
        openModal(t('settings.ddnsAdded'), `
            <p class="text-sm mb-1">${t('settings.ddnsKeyCreated')}</p>
            <div class="form-group"><label>${t('settings.ddnsKey')}</label>
                <input type="text" value="${escHtml(key)}" readonly onclick="this.select()" style="font-family:monospace;font-size:0.85rem"></div>
            <div class="form-group"><label>${t('settings.ddnsUpdateUrl')}</label>
                <input type="text" value="${escHtml(updateUrl)}" readonly onclick="this.select()" style="font-family:monospace;font-size:0.85rem"></div>
            <button class="btn btn-primary" onclick="closeModal();renderDDNSSection()">${t('common.save')}</button>
        `);
    } catch (err) { showToast(err.message, 'error'); }
}

function ddnsURL(key, hostname) {
    let url = `${location.origin}/api/ddns/update?key=${encodeURIComponent(key || 'YOUR_KEY')}`;
    if (hostname) url += '&hostname=' + encodeURIComponent(hostname);
    return url + '&ip=auto';
}

function copyDDNSUrl(key, hostname) {
    copyText(ddnsURL(key, hostname), t('settings.ddnsCopied'));
}

async function deleteZoneDDNSKey(id) {
    try {
        await API.delete('/api/ddns/keys/' + encodeURIComponent(id));
        showToast(t('settings.ddnsDeleted'), 'success');
        renderDDNSSection();
    } catch (err) { showToast(err.message, 'error'); }
}
