async function renderLookup() {
    const el = document.getElementById('page-content');
    el.innerHTML = `
        <div class="page-header"><h1>${t('lookup.title')}</h1></div>
        <div class="card">
            <form id="lookup-form">
                <div class="form-row">
                    <div class="form-group" style="flex:2;min-width:0"><label>${t('lookup.domain')}</label><input type="text" id="lu-domain" placeholder="example.com" required></div>
                    <div class="form-group"><label>${t('lookup.type')}</label>
                        <select id="lu-type">
                            ${['A','AAAA','CNAME','MX','NS','TXT','SRV','SOA','PTR','CAA','HTTPS','SVCB','DNAME','NAPTR','SSHFP','TLSA','URI','AFSDB','LOC','RP','HINFO','MINFO','MB','MG','MR','DNSKEY','DS','RRSIG','NSEC','NSEC3','ANY'].map(x => `<option>${x}</option>`).join('')}
                        </select>
                    </div>
                    <div class="form-group"><label>${t('lookup.server')}</label><input type="text" id="lu-server" value="" placeholder="${t('lookup.serverPlaceholder')}"></div>
                </div>
                <button type="submit" class="btn btn-primary">${t('lookup.btn')}</button>
            </form>
        </div>
        <div id="lookup-result"></div>`;
    document.getElementById('lookup-form').addEventListener('submit', async (e) => {
        e.preventDefault();
        document.getElementById('lookup-result').innerHTML = '<div class="card">' + t('lookup.querying') + '</div>';
        try {
            const data = await API.post('/api/tools/lookup', {
                domain: document.getElementById('lu-domain').value,
                type: document.getElementById('lu-type').value,
                server: document.getElementById('lu-server').value,
            });
            let html = `<div class="card">
                <div class="card-header"><h3>${t('lookup.result')}</h3><span class="text-sm text-muted">${escHtml(data.server || '')} · ${escHtml(data.rtt_ms)}ms</span></div>
                <div style="margin-bottom:0.8rem">
                    <span class="badge ${data.rcode==='NOERROR'?'badge-success':'badge-danger'}">${escHtml(data.rcode)}</span>
                    ${data.aa ? '<span class="badge badge-info">AA</span>' : ''}
                    ${data.ra ? '<span class="badge badge-warning">RA</span>' : ''}
                    ${data.tc ? '<span class="badge badge-danger">TC</span>' : ''}
                </div>`;
            const cols = [{label: t('lookup.name'),key:'name'},{label: t('lookup.type'),key:'type'},{label: t('lookup.ttl'),key:'ttl'},{label: t('lookup.value'),render: r => `<code class="word-break">${escHtml(r.value)}</code>`}];
            if (!data.answers.length && !data.authority.length) {
                html += `<p class="text-muted">${t('lookup.noAnswer')}</p>`;
            }
            if (data.answers.length > 0) {
                html += `<h4 style="font-size:0.85rem;margin-bottom:0.5rem">${t('lookup.answerSection')}</h4>`;
                html += renderTable(cols, data.answers);
            }
            if (data.authority.length > 0) {
                html += `<h4 style="font-size:0.85rem;margin:0.8rem 0 0.5rem">${t('lookup.authoritySection')}</h4>`;
                html += renderTable(cols, data.authority);
            }
            if (data.additional && data.additional.length > 0) {
                html += `<h4 style="font-size:0.85rem;margin:0.8rem 0 0.5rem">${t('lookup.additionalSection')}</h4>`;
                html += renderTable(cols, data.additional);
            }
            html += '</div>';
            document.getElementById('lookup-result').innerHTML = html;
        } catch (err) {
            document.getElementById('lookup-result').innerHTML = '<div class="card error-msg">' + escHtml(err.message) + '</div>';
        }
    });
}
