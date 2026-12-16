let qlTab = 'live';
let _qlPage = 1;
let _qlhPage = 1;
const QL_PAGE_SIZE = 50;

async function renderQueryLog() {
    const el = document.getElementById('page-content');
    el.innerHTML = `
        <div class="page-header"><h1>${t('ql.title')}</h1></div>
        <div class="btn-group pill-tabs mb-1">
            <button class="btn ${qlTab==='live'?'btn-primary':'btn-outline'}" onclick="qlTab='live';_qlPage=1;renderQueryLog()">${t('ql.live')}</button>
            <button class="btn ${qlTab==='history'?'btn-primary':'btn-outline'}" onclick="qlTab='history';_qlhPage=1;renderQueryLog()">${t('ql.history')}</button>
        </div>
        <div id="ql-content">${t('common.loading')}</div>`;
    if (qlTab === 'live') renderLiveLog();
    else renderHistoryLog();
}

async function renderLiveLog() {
    const container = document.getElementById('ql-content');
    container.innerHTML = `
        <div class="filter-bar">
            <input type="text" id="ql-filter" placeholder="${t('ql.filterDomain')}" oninput="_qlPage=1;filterQueryLog()">
            <select id="ql-type" onchange="_qlPage=1;filterQueryLog()">
                <option value="">${t('ql.allTypes')}</option>
                <option>A</option><option>AAAA</option><option>CNAME</option><option>MX</option><option>NS</option><option>TXT</option><option>SRV</option>
            </select>
            <button class="btn btn-outline btn-sm" onclick="renderQueryLog()">${t('common.refresh')}</button>
        </div>
        <div id="ql-table">${t('common.loading')}</div>
        <div id="ql-pager"></div>`;
    try {
        const entries = await API.get('/api/stats/queries?limit=500');
        window._qlEntries = entries;
        _qlPage = 1;
        filterQueryLog();
    } catch (err) {
        document.getElementById('ql-table').innerHTML = '<div class="error-msg">' + escHtml(err.message) + '</div>';
    }
}

function filterQueryLog() {
    const filter = (document.getElementById('ql-filter')?.value || '').toLowerCase();
    const type = document.getElementById('ql-type')?.value || '';
    let entries = window._qlEntries || [];
    if (filter) entries = entries.filter(e => (e.domain || '').toLowerCase().includes(filter) || (e.client_ip || '').includes(filter));
    if (type) entries = entries.filter(e => e.type === type);
    window._qlFiltered = entries;
    renderQlPage(entries, _qlPage, 'ql');
}

async function renderHistoryLog() {
    const container = document.getElementById('ql-content');
    container.innerHTML = `
        <div class="filter-bar">
            <select id="ql-day" onchange="_qlhPage=1;loadHistoryDay()">
                <option value="">${t('ql.selectDate')}</option>
            </select>
            <input type="text" id="qlh-filter" placeholder="${t('ql.filterDomain')}" oninput="_qlhPage=1;filterHistoryLog()">
            <button class="btn btn-outline btn-sm" onclick="loadHistoryDay()">${t('common.refresh')}</button>
            <button class="btn btn-outline btn-sm" onclick="exportCSV()">${t('ql.exportCSV')}</button>
        </div>
        <div id="ql-table">${t('ql.selectDateMsg')}</div>
        <div id="ql-pager"></div>`;
    try {
        const days = await API.get('/api/logs/days');
        const sel = document.getElementById('ql-day');
        for (const d of days) {
            const opt = document.createElement('option');
            opt.value = d;
            opt.textContent = d;
            sel.appendChild(opt);
        }
        if (days.length > 0) { sel.value = days[0]; loadHistoryDay(); }
    } catch (err) {
        document.getElementById('ql-table').innerHTML = '<div class="error-msg">' + escHtml(err.message) + '</div>';
    }
}

async function loadHistoryDay() {
    const day = document.getElementById('ql-day')?.value;
    if (!day) return;
    document.getElementById('ql-table').innerHTML = t('common.loading');
    try {
        const data = await API.get(`/api/logs/${encodeURIComponent(day)}?limit=5000`);
        window._qlHistEntries = data.entries || [];
        _qlhPage = 1;
        filterHistoryLog();
    } catch (err) {
        document.getElementById('ql-table').innerHTML = '<div class="error-msg">' + escHtml(err.message) + '</div>';
    }
}

function filterHistoryLog() {
    const filter = (document.getElementById('qlh-filter')?.value || '').toLowerCase();
    let entries = window._qlHistEntries || [];
    if (filter) entries = entries.filter(e => (e.domain || '').toLowerCase().includes(filter) || (e.client_ip || '').includes(filter));
    window._qlhFiltered = entries;
    renderQlPage(entries, _qlhPage, 'qlh');
}

function renderQlPage(entries, page, prefix) {
    const total = entries.length;
    const totalPages = Math.max(1, Math.ceil(total / QL_PAGE_SIZE));
    if (page > totalPages) page = totalPages;
    if (page < 1) page = 1;

    const start = (page - 1) * QL_PAGE_SIZE;
    const pageEntries = entries.slice(start, start + QL_PAGE_SIZE);

    document.getElementById('ql-table').innerHTML = renderTable(qlColumns(), pageEntries);

    // Build pager
    const pager = document.getElementById('ql-pager');
    if (totalPages <= 1) { pager.innerHTML = ''; return; }

    let html = '<div class="pagination">';
    html += `<button class="btn btn-outline btn-sm" ${page<=1?'disabled':''} onclick="${prefix}GoPage(${page-1})">&laquo;</button>`;

    const range = buildPageRange(page, totalPages);
    for (const p of range) {
        if (p === '...') {
            html += '<span class="pagination-dots">...</span>';
        } else {
            html += `<button class="btn btn-sm ${p===page?'btn-primary':'btn-outline'}" onclick="${prefix}GoPage(${p})">${p}</button>`;
        }
    }

    html += `<button class="btn btn-outline btn-sm" ${page>=totalPages?'disabled':''} onclick="${prefix}GoPage(${page+1})">&raquo;</button>`;
    html += `<span class="text-sm text-muted" style="margin-left:0.5rem">${start+1}-${Math.min(start+QL_PAGE_SIZE, total)} / ${total}</span>`;
    html += '</div>';
    pager.innerHTML = html;
}

function buildPageRange(current, total) {
    if (total <= 7) return Array.from({length: total}, (_, i) => i + 1);
    const pages = [];
    pages.push(1);
    if (current > 3) pages.push('...');
    for (let i = Math.max(2, current - 1); i <= Math.min(total - 1, current + 1); i++) pages.push(i);
    if (current < total - 2) pages.push('...');
    pages.push(total);
    return pages;
}

function qlGoPage(p) { _qlPage = p; renderQlPage(window._qlFiltered || [], p, 'ql'); }
function qlhGoPage(p) { _qlhPage = p; renderQlPage(window._qlhFiltered || [], p, 'qlh'); }

function qlColumns() {
    return [
        {label: t('ql.time'), render: r => new Date(r.timestamp).toLocaleString(i18n.lang)},
        {label: t('ql.clientIP'), key:'client_ip'},
        {label: t('ql.domain'), render: r => r.blocked ? `<span class="badge badge-danger">${t('ql.blocked')}</span> ${escHtml(r.domain)}` : escHtml(r.domain)},
        {label: t('ql.type'), render: r => `<span class="badge badge-info">${escHtml(r.type)}</span>`},
        {label: t('ql.rcode'), render: r => `<span class="badge ${r.rcode==='NOERROR'?'badge-success':(r.rcode==='NXDOMAIN'?'badge-warning':'badge-danger')}">${escHtml(r.rcode)}</span>`},
        {label: t('ql.answers'), key:'answer_count'},
        {label: t('ql.duration'), render: r => (Number(r.duration_ms) || 0).toFixed(2) + 'ms'},
        {label: t('ql.zone'), key:'zone'},
    ];
}

function exportCSV() {
    const day = document.getElementById('ql-day')?.value;
    if (!day) { showToast(t('ql.selectDateFirst'), 'error'); return; }
    API.download(`/api/logs/${encodeURIComponent(day)}/export`, `querylog-${day}.csv`)
        .catch(err => showToast(err.message, 'error'));
}
