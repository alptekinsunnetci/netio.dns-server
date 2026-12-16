async function renderTemplates() {
    const el = document.getElementById('page-content');
    el.innerHTML = `
        <div class="page-header"><h1>${t('tpl.title')}</h1>
            <button class="btn btn-primary" onclick="showCreateTemplateModal()">${t('tpl.newTemplate')}</button>
        </div>
        <div id="templates-list">${t('common.loading')}</div>`;
    try {
        const templates = await API.get('/api/templates');
        if (!templates.length) {
            document.getElementById('templates-list').innerHTML = '<div class="empty-state"><p>' + t('tpl.noTemplates') + '</p></div>';
            return;
        }
        document.getElementById('templates-list').innerHTML = renderTable(
            [
                {label: t('tpl.templateName'), render: r => `<strong>${escHtml(r.name)}</strong>`},
                {label: t('tpl.templateDesc'), render: r => `<span class="text-muted">${escHtml(r.description || '')}</span>`},
                {label: t('tpl.recordCount'), render: r => `<span class="badge badge-info">${(r.records || []).length}</span>`},
                {label: t('tpl.created'), render: r => escHtml(new Date(r.created_at).toLocaleDateString(i18n.lang))},
                {label: t('common.actions'), render: r => `<div class="btn-group">
                    <button class="btn btn-sm btn-outline" onclick="showEditTemplateModal(${jsArg(r.id)})">${t('common.edit')}</button>
                    <button class="btn btn-sm btn-danger" onclick="deleteTemplate(${jsArg(r.id)}, ${jsArg(r.name)})">${t('common.delete')}</button>
                </div>`},
            ],
            templates
        );
    } catch (err) {
        document.getElementById('templates-list').innerHTML = '<div class="error-msg">' + escHtml(err.message) + '</div>';
    }
}

function buildRecordEditorHTML(records) {
    let rows = '';
    if (records && records.length) {
        records.forEach((r, i) => rows += buildRecordRowHTML(i, r));
    }
    return `
        <div class="record-editor" id="record-editor">
            <div class="record-editor-header">
                <strong>${t('tpl.recordCount')}</strong>
                <button type="button" class="btn btn-sm btn-outline" onclick="addRecordRow()">${t('tpl.addRecord')}</button>
            </div>
            <div id="record-rows">${rows}</div>
            <p class="text-sm text-muted mt-1">${t('tpl.placeholderHelp')}</p>
        </div>`;
}

function buildRecordRowHTML(idx, rec) {
    rec = rec || { name: '@', type: 'A', ttl: 300, value: '', values: [] };
    const types = ['A','AAAA','CNAME','MX','TXT','SRV','PTR','NS'];
    const typeOpts = types.map(tp => `<option value="${tp}" ${rec.type === tp ? 'selected' : ''}>${tp}</option>`).join('');

    let valueField = '';
    if (rec.type === 'CNAME') {
        valueField = `<input type="text" class="rec-value" value="${escHtml(rec.value || '')}" placeholder="${t('tpl.recordValue')}">`;
    } else if (rec.type === 'MX') {
        const mxEntries = Array.isArray(rec.values) ? rec.values : [];
        const mxStr = mxEntries.map(v => (v.preference || 0) + ' ' + (v.host || '')).join(', ');
        valueField = `<input type="text" class="rec-values" value="${escHtml(mxStr)}" placeholder="10 mail.example.com., 20 mail2.example.com.">`;
    } else if (rec.type === 'SRV') {
        const srvEntries = Array.isArray(rec.values) ? rec.values : [];
        const srvStr = srvEntries.map(v => (v.priority||0)+' '+(v.weight||0)+' '+(v.port||0)+' '+(v.target||'')).join(', ');
        valueField = `<input type="text" class="rec-values" value="${escHtml(srvStr)}" placeholder="10 60 5060 sip.example.com.">`;
    } else {
        const vals = Array.isArray(rec.values) ? rec.values.join(', ') : '';
        valueField = `<input type="text" class="rec-values" value="${escHtml(vals)}" placeholder="${t('tpl.recordValues')}">`;
    }

    return `<div class="record-row" data-idx="${idx}">
        <select class="rec-type" onchange="onRecordTypeChange(this)">${typeOpts}</select>
        <input type="text" class="rec-name" value="${escHtml(rec.name || '@')}" placeholder="${t('tpl.recordName')}">
        <input type="number" class="rec-ttl" value="${escHtml(rec.ttl || 300)}" placeholder="${t('tpl.recordTTL')}">
        ${valueField}
        <button type="button" class="btn btn-sm btn-danger" onclick="removeRecordRow(this)">&times;</button>
    </div>`;
}

function addRecordRow() {
    const container = document.getElementById('record-rows');
    const idx = container.children.length;
    container.insertAdjacentHTML('beforeend', buildRecordRowHTML(idx, null));
}

function removeRecordRow(btn) {
    btn.closest('.record-row').remove();
}

function onRecordTypeChange(sel) {
    const row = sel.closest('.record-row');
    const type = sel.value;
    // Remove old value fields
    const oldVal = row.querySelector('.rec-value');
    const oldVals = row.querySelector('.rec-values');
    if (oldVal) oldVal.remove();
    if (oldVals) oldVals.remove();

    let html = '';
    if (type === 'CNAME') {
        html = `<input type="text" class="rec-value" value="" placeholder="${t('tpl.recordValue')}">`;
    } else if (type === 'MX') {
        html = `<input type="text" class="rec-values" value="" placeholder="10 mail.example.com., 20 mail2.example.com.">`;
    } else if (type === 'SRV') {
        html = `<input type="text" class="rec-values" value="" placeholder="10 60 5060 sip.example.com.">`;
    } else {
        html = `<input type="text" class="rec-values" value="" placeholder="${t('tpl.recordValues')}">`;
    }
    const btn = row.querySelector('.btn-danger');
    btn.insertAdjacentHTML('beforebegin', html);
}

function collectRecords() {
    const rows = document.querySelectorAll('#record-rows .record-row');
    const records = [];
    rows.forEach(row => {
        const type = row.querySelector('.rec-type').value;
        const name = row.querySelector('.rec-name').value || '@';
        const ttl = parseInt(row.querySelector('.rec-ttl').value) || 300;
        const rec = { name, type, ttl };

        if (type === 'CNAME') {
            rec.value = (row.querySelector('.rec-value') || {}).value || '';
        } else if (type === 'MX') {
            const raw = (row.querySelector('.rec-values') || {}).value || '';
            rec.values = raw.split(',').map(s => s.trim()).filter(Boolean).map(entry => {
                const parts = entry.trim().split(/\s+/);
                return { preference: parseInt(parts[0]) || 0, host: parts[1] || '' };
            });
        } else if (type === 'SRV') {
            const raw = (row.querySelector('.rec-values') || {}).value || '';
            rec.values = raw.split(',').map(s => s.trim()).filter(Boolean).map(entry => {
                const parts = entry.trim().split(/\s+/);
                return { priority: parseInt(parts[0])||0, weight: parseInt(parts[1])||0, port: parseInt(parts[2])||0, target: parts[3]||'' };
            });
        } else {
            const raw = (row.querySelector('.rec-values') || {}).value || '';
            rec.values = raw.split(',').map(s => s.trim()).filter(Boolean);
        }
        records.push(rec);
    });
    return records;
}

function showCreateTemplateModal() {
    openModal(t('tpl.createTemplate'), `
        <form id="template-form">
            <div class="form-group"><label>${t('tpl.templateName')}</label><input type="text" id="tf-name" required></div>
            <div class="form-group"><label>${t('tpl.templateDesc')}</label><input type="text" id="tf-desc"></div>
            <div class="form-group"><label>${t('tpl.defaultTTL')}</label><input type="number" id="tf-ttl" value="300"></div>
            ${buildRecordEditorHTML([])}
            <button type="submit" class="btn btn-primary btn-block" style="margin-top:1rem">${t('tpl.createBtn')}</button>
        </form>
    `);
    document.getElementById('template-form').addEventListener('submit', async (e) => {
        e.preventDefault();
        try {
            await API.post('/api/templates', {
                name: document.getElementById('tf-name').value,
                description: document.getElementById('tf-desc').value,
                ttl_default: parseInt(document.getElementById('tf-ttl').value) || 300,
                records: collectRecords(),
            });
            closeModal();
            showToast(t('tpl.templateCreated'), 'success');
            renderTemplates();
        } catch (err) { showToast(err.message, 'error'); }
    });
}

async function showEditTemplateModal(id) {
    let tpl;
    try {
        tpl = await API.get('/api/templates/' + encodeURIComponent(id));
    } catch (err) {
        showToast(t('tpl.notFound'), 'error');
        return;
    }

    openModal(t('tpl.editTemplate'), `
        <form id="template-form">
            <div class="form-group"><label>${t('tpl.templateName')}</label><input type="text" id="tf-name" value="${escHtml(tpl.name)}" required></div>
            <div class="form-group"><label>${t('tpl.templateDesc')}</label><input type="text" id="tf-desc" value="${escHtml(tpl.description || '')}"></div>
            <div class="form-group"><label>${t('tpl.defaultTTL')}</label><input type="number" id="tf-ttl" value="${tpl.ttl_default || 300}"></div>
            ${buildRecordEditorHTML(tpl.records || [])}
            <button type="submit" class="btn btn-primary btn-block" style="margin-top:1rem">${t('tpl.updateBtn')}</button>
        </form>
    `);
    document.getElementById('template-form').addEventListener('submit', async (e) => {
        e.preventDefault();
        try {
            await API.put('/api/templates/' + encodeURIComponent(id), {
                name: document.getElementById('tf-name').value,
                description: document.getElementById('tf-desc').value,
                ttl_default: parseInt(document.getElementById('tf-ttl').value) || 300,
                records: collectRecords(),
            });
            closeModal();
            showToast(t('tpl.templateUpdated'), 'success');
            renderTemplates();
        } catch (err) { showToast(err.message, 'error'); }
    });
}

async function deleteTemplate(id, name) {
    if (!confirm(t('tpl.deleteConfirm', {name}))) return;
    try {
        await API.del('/api/templates/' + encodeURIComponent(id));
        showToast(t('tpl.templateDeleted'), 'success');
        renderTemplates();
    } catch (err) { showToast(err.message, 'error'); }
}
