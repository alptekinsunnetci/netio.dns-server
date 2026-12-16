async function renderDashboard() {
    const el = document.getElementById('page-content');
    el.innerHTML = '<div class="page-header"><h1>' + t('dash.title') + '</h1></div><div id="dash-content">' + t('common.loading') + '</div>';

    if (!API.isAdmin()) {
        return renderUserDashboard();
    }

    try {
        const [stats, cache, queries, hourly] = await Promise.all([
            API.get('/api/stats'),
            API.get('/api/cache/stats'),
            API.get('/api/stats/queries?limit=10'),
            API.get('/api/stats/hourly').catch(() => null),
        ]);

        const uptime = formatUptime(stats.uptime_seconds);
        let html = `
        <div class="card-grid" style="grid-template-columns:repeat(auto-fill,minmax(160px,1fr))">
            <div class="stat-card"><div class="stat-label">${t('dash.totalZones')}</div><div class="stat-value accent">${stats.total_zones}</div></div>
            <div class="stat-card"><div class="stat-label">${t('dash.totalQueries')}</div><div class="stat-value">${(stats.total_queries || 0).toLocaleString(i18n.lang)}</div></div>
            <div class="stat-card"><div class="stat-label">${t('dash.cacheHitRate')}</div><div class="stat-value success">${(cache.hit_rate || 0).toFixed(1)}%</div></div>
            <div class="stat-card"><div class="stat-label">${t('dash.uptime')}</div><div class="stat-value">${uptime}</div></div>
            <div class="stat-card"><div class="stat-label">${t('dash.blockedQueries')}</div><div class="stat-value danger">${(stats.blocked_queries || 0).toLocaleString(i18n.lang)}</div></div>
            <div class="stat-card"><div class="stat-label">${t('dash.slowQueries')}</div><div class="stat-value warning">${(stats.slow_queries || 0).toLocaleString(i18n.lang)}</div></div>
        </div>

        <div class="card">
            <div class="card-header"><h3>${t('dash.systemStatus')}</h3></div>
            <div class="card-grid" style="grid-template-columns:repeat(auto-fill,minmax(130px,1fr))">
                <div class="stat-card"><div class="stat-label">${t('dash.resolver')}</div><div class="stat-value ${stats.resolver_enabled ? 'success' : ''}">${stats.resolver_enabled ? t('common.on') : t('common.off')}</div></div>
                <div class="stat-card"><div class="stat-label">${t('dash.geodns')}</div><div class="stat-value ${stats.geodns_enabled ? 'success' : ''}">${stats.geodns_enabled ? t('common.on') : t('common.off')}</div></div>
                <div class="stat-card"><div class="stat-label">${t('dash.blocklist')}</div><div class="stat-value ${stats.blocklist_enabled ? 'success' : ''}">${stats.blocklist_enabled ? t('common.on') : t('common.off')}</div></div>
                <div class="stat-card"><div class="stat-label">${t('dash.forwarder')}</div><div class="stat-value ${stats.forwarder_enabled ? 'success' : ''}">${stats.forwarder_enabled ? t('common.on') : t('common.off')}</div></div>
                <div class="stat-card"><div class="stat-label">${t('dash.dnssec')}</div><div class="stat-value ${stats.dnssec_enabled ? 'success' : ''}">${stats.dnssec_enabled ? t('common.on') : t('common.off')}</div></div>
                <div class="stat-card"><div class="stat-label">${t('dash.cacheHits')}</div><div class="stat-value success">${(cache.hits || 0).toLocaleString(i18n.lang)}</div></div>
                <div class="stat-card"><div class="stat-label">${t('dash.cacheMisses')}</div><div class="stat-value warning">${(cache.misses || 0).toLocaleString(i18n.lang)}</div></div>
            </div>
        </div>
        `;

        // Hourly chart
        if (hourly && Object.keys(hourly).length > 0) {
            html += `<div class="card"><div class="card-header"><h3>${t('dash.hourlyQueries')}</h3></div>
                <div id="hourly-chart" style="width:100%;height:180px;position:relative"></div></div>`;
        }

        if (stats.type_distribution && Object.keys(stats.type_distribution).length > 0) {
            html += '<div class="card"><div class="card-header"><h3>' + t('dash.queryTypeDist') + '</h3></div><div class="card-grid" style="grid-template-columns:repeat(auto-fill,minmax(90px,1fr))">';
            const types = Object.entries(stats.type_distribution).sort((a, b) => b[1] - a[1]);
            for (const [type, count] of types) {
                html += `<div class="stat-card" style="padding:0.8rem"><div class="stat-label">${escHtml(type)}</div><div class="stat-value" style="font-size:1.1rem">${Number(count).toLocaleString(i18n.lang)}</div></div>`;
            }
            html += '</div></div>';
        }

        const zoneStats = (stats.zone_stats || []).filter(z => z.zone && z.zone !== 'unknown').slice(0, 8);
        if (zoneStats.length > 0) {
            const maxZ = Math.max(...zoneStats.map(z => z.query_count), 1);
            html += '<div class="card"><div class="card-header"><h3>' + t('dash.topZones') + '</h3></div><div class="bar-list">';
            for (const z of zoneStats) {
                const pct = Math.max(2, Math.round(z.query_count / maxZ * 100));
                html += `<div class="bar-row"><span class="bar-label">${escHtml(z.zone)}</span><span class="bar-track"><span class="bar-fill" style="width:${pct}%"></span></span><span class="bar-value">${z.query_count.toLocaleString(i18n.lang)}</span></div>`;
            }
            html += '</div></div>';
        }

        if (queries && queries.length > 0) {
            html += '<div class="card"><div class="card-header"><h3>' + t('dash.recentQueries') + '</h3></div>';
            html += renderTable(
                [
                    {label: t('dash.time'), render: r => new Date(r.timestamp).toLocaleTimeString(i18n.lang)},
                    {label: t('dash.client'), key:'client_ip'},
                    {label: t('dash.domain'), render: r => r.blocked ? `<span class="badge badge-danger">${t('ql.blocked')}</span> ${escHtml(r.domain)}` : escHtml(r.domain)},
                    {label: t('dash.type'), key:'type'},
                    {label: t('dash.rcode'), render: r => `<span class="badge ${r.rcode==='NOERROR'?'badge-success':'badge-danger'}">${escHtml(r.rcode)}</span>`},
                    {label: t('dash.duration'), render: r => (r.duration_ms || 0).toFixed(2) + 'ms'},
                ],
                queries
            );
            html += '</div>';
        }

        document.getElementById('dash-content').innerHTML = html;

        // Draw hourly chart after DOM is ready
        if (hourly && Object.keys(hourly).length > 0) {
            drawHourlyChart(hourly);
        }
    } catch (err) {
        document.getElementById('dash-content').innerHTML = '<div class="error-msg">' + escHtml(err.message) + '</div>';
    }
}

async function renderUserDashboard() {
    try {
        const zones = await API.get('/api/zones');
        const zoneList = zones || [];
        let html = `
        <div class="card-grid">
            <div class="stat-card"><div class="stat-label">${t('dash.myZones')}</div><div class="stat-value accent">${zoneList.length}</div></div>
            <div class="stat-card"><div class="stat-label">${t('dash.myRecords')}</div><div class="stat-value">${zoneList.reduce((sum, z) => sum + (z.records || 0), 0)}</div></div>
        </div>`;

        if (zoneList.length > 0) {
            html += '<div class="card"><div class="card-header"><h3>' + t('dash.myZones') + '</h3></div>';
            html += renderTable(
                [
                    {label: t('zones.zone'), render: r => `<a href="#/zone/${encodeURIComponent(r.zone)}" onclick="App.navigate('zone-detail',${jsArg(r.zone)});return false"><strong>${escHtml(r.zone)}</strong></a>`},
                    {label: t('zones.serial'), key: 'serial'},
                    {label: t('zones.records'), key: 'records'},
                    {label: t('common.actions'), render: r => `<button class="btn btn-sm btn-outline" onclick="App.navigate('zone-detail',${jsArg(r.zone)})">${t('zones.manage')}</button>`},
                ],
                zoneList
            );
            html += '</div>';
        } else {
            html += `<div class="card"><div class="empty-state"><p>${t('zones.noZones')}</p></div></div>`;
        }

        document.getElementById('dash-content').innerHTML = html;
    } catch (err) {
        document.getElementById('dash-content').innerHTML = '<div class="error-msg">' + escHtml(err.message) + '</div>';
    }
}

function drawHourlyChart(data) {
    const container = document.getElementById('hourly-chart');
    if (!container) return;

    const hours = [];
    for (let i = 0; i < 24; i++) {
        const label = String(i).padStart(2, '0') + ':00';
        hours.push({ label, value: data[label] || 0 });
    }

    const maxVal = Math.max(...hours.map(h => h.value), 1);
    const w = container.clientWidth || 600;
    const h = 160;
    const barW = Math.max(6, (w - 60) / 24 - 3);
    const chartH = h - 30;

    let svg = `<svg width="${w}" height="${h}" style="display:block">`;
    // Grid lines
    svg += `<text x="0" y="12" fill="var(--text-muted)" font-size="10" font-family="Inter,sans-serif">${maxVal}</text>`;
    svg += `<text x="0" y="${chartH}" fill="var(--text-muted)" font-size="10" font-family="Inter,sans-serif">0</text>`;
    svg += `<line x1="30" y1="1" x2="${w}" y2="1" stroke="var(--border)" stroke-width="0.5"/>`;
    svg += `<line x1="30" y1="${Math.floor(chartH/2)}" x2="${w}" y2="${Math.floor(chartH/2)}" stroke="var(--border)" stroke-width="0.3" stroke-dasharray="4 4"/>`;
    svg += `<line x1="30" y1="${chartH}" x2="${w}" y2="${chartH}" stroke="var(--border)" stroke-width="0.5"/>`;

    // Gradient definition
    svg += `<defs><linearGradient id="barGrad" x1="0" y1="0" x2="0" y2="1"><stop offset="0%" stop-color="var(--accent)" stop-opacity="0.9"/><stop offset="100%" stop-color="var(--accent-solid)" stop-opacity="0.6"/></linearGradient></defs>`;

    hours.forEach((item, i) => {
        const x = 35 + i * ((w - 45) / 24);
        const barH = Math.max(1, (item.value / maxVal) * (chartH - 5));
        const y = chartH - barH;
        svg += `<rect x="${x}" y="${y}" width="${barW}" height="${barH}" rx="3" fill="url(#barGrad)"><title>${item.label}: ${item.value}</title></rect>`;
        if (i % 3 === 0) {
            svg += `<text x="${x + barW / 2}" y="${h - 2}" fill="var(--text-muted)" font-size="9" text-anchor="middle" font-family="Inter,sans-serif">${item.label.substring(0, 2)}</text>`;
        }
    });

    svg += '</svg>';
    container.innerHTML = svg;
}

function formatUptime(seconds) {
    const d = Math.floor(seconds / 86400);
    const h = Math.floor((seconds % 86400) / 3600);
    const m = Math.floor((seconds % 3600) / 60);
    if (d > 0) return `${d}d ${h}h`;
    if (h > 0) return `${h}h ${m}m`;
    return `${m}m`;
}
