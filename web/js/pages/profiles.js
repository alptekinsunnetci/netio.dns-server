let _profileCategories = [];

// Extended icon set for full customization
const PROFILE_ICONS = {
    'child':    '👶',
    'teen':     '🧑',
    'adult':    '👤',
    'student':  '🎓',
    'elder':    '👴',
    'office':   '💼',
    'guest':    '🏠',
    'gaming':   '🎮',
    'phone':    '📱',
    'laptop':   '💻',
    'tv':       '📺',
    'tablet':   '📋',
    'iot':      '🔌',
    'camera':   '📷',
    'shield':   '🛡️',
    'lock':     '🔒',
    'star':     '⭐',
    'heart':    '❤️',
};

async function renderProfiles() {
    const el = document.getElementById('page-content');
    el.innerHTML = '<div class="page-header"><h1>' + t('prof.title') + '</h1></div><div id="prof-content">' + t('common.loading') + '</div>';
    try {
        const [profiles, categories] = await Promise.all([
            API.get('/api/profiles'),
            API.get('/api/profiles/categories').catch(() => []),
        ]);
        _profileCategories = categories || [];

        let html = `<p class="text-muted">${t('prof.desc')}</p>`;

        // Add profile button
        html += `<div class="card"><div class="card-header"><h3>${t('prof.title')}</h3>
            <button class="btn btn-primary btn-sm" onclick="showProfileModal()">${t('prof.addProfile')}</button>
        </div>`;

        if (!profiles || profiles.length === 0) {
            html += `<div class="empty-state"><p>${t('prof.noProfiles')}</p></div>`;
        } else {
            html += '<div class="card-grid">';
            for (const p of profiles) {
                const icon = PROFILE_ICONS[p.icon] || '👤';
                const statusBadge = p.enabled
                    ? `<span class="badge badge-success">${t('common.enabled')}</span>`
                    : `<span class="badge">${t('common.disabled')}</span>`;
                const devCount = (p.devices || []).length;
                const catCount = (p.blocked_categories || []).length;
                const features = [];
                if (p.safe_search) features.push('🔒');
                if (p.schedule && p.schedule.enabled) features.push('⏰');
                if ((p.custom_blacklist || []).length) features.push('🚫');
                if ((p.custom_whitelist || []).length) features.push('✅');
                const featureStr = features.length ? ' ' + features.join('') : '';

                html += `<div class="stat-card clickable" onclick="showProfileModal(${jsArg(p.id)})">
                    <div class="flex items-center gap-1 mb-1">
                        <span style="font-size:1.8rem">${icon}</span>
                        <div>
                            <div class="text-bold" style="font-size:1.1rem">${escHtml(p.name)}${featureStr}</div>
                            ${statusBadge}
                        </div>
                    </div>
                    <div class="text-sm text-muted">${devCount} ${t('prof.deviceCount')} · ${catCount} ${t('prof.categoryCount')}</div>
                </div>`;
            }
            html += '</div>';
        }
        html += '</div>';

        document.getElementById('prof-content').innerHTML = html;
    } catch (err) {
        document.getElementById('prof-content').innerHTML = '<div class="error-msg">' + escHtml(err.message) + '</div>';
    }
}

function showProfileModal(editId) {
    API.get('/api/profiles').then(profiles => {
        let p = null;
        if (editId) {
            p = (profiles || []).find(x => x.id === editId);
        }
        const isEdit = !!p;
        const title = isEdit ? t('prof.editProfile') : t('prof.addProfile');

        const name = p ? p.name : '';
        const icon = p ? p.icon : 'shield';
        const enabled = p ? p.enabled : true;
        const safeSearch = p ? p.safe_search : false;
        const blockedCats = p ? (p.blocked_categories || []) : [];
        const devices = p ? (p.devices || []) : [];
        const schedule = p && p.schedule ? p.schedule : { enabled: false, weekday_start: '08:00', weekday_end: '21:00', weekend_start: '09:00', weekend_end: '22:00' };
        const blacklist = p ? (p.custom_blacklist || []).join('\n') : '';
        const whitelist = p ? (p.custom_whitelist || []).join('\n') : '';

        // Icon selector — grid of clickable icons
        let iconGrid = '';
        for (const [key, emoji] of Object.entries(PROFILE_ICONS)) {
            const sel = key === icon ? ' selected' : '';
            iconGrid += `<span class="icon-opt${sel}" data-icon="${key}" onclick="selectProfileIcon(this, '${key}')" title="${key}">${emoji}</span>`;
        }

        // Category checkboxes
        let catCheckboxes = '';
        for (const cat of _profileCategories) {
            const checked = blockedCats.includes(cat) ? 'checked' : '';
            catCheckboxes += `<label class="flex items-center gap-1" style="margin-right:1rem;margin-bottom:0.3rem">
                <input type="checkbox" class="prof-cat-cb" value="${escHtml(cat)}" ${checked}> ${escHtml(cat)}
            </label>`;
        }
        if (!_profileCategories.length) {
            catCheckboxes = `<span class="text-muted">${t('prof.noCategoriesAvailable')}</span>`;
        }

        // Device rows
        let deviceRows = '';
        for (let i = 0; i < devices.length; i++) {
            deviceRows += deviceRowHTML(i, devices[i].name, devices[i].ip);
        }

        const html = `
        <form id="prof-form">
            <div class="form-row">
                <div class="form-group" style="flex:2">
                    <label>${t('prof.name')}</label>
                    <input type="text" id="prof-name" value="${escHtml(name)}" placeholder="${t('prof.name')}" required>
                </div>
                <div class="form-group" style="flex:0 0 auto">
                    <label>${t('common.enabled')}</label>
                    <label class="toggle-switch" style="margin-top:0.4rem">
                        <input type="checkbox" id="prof-enabled" ${enabled ? 'checked' : ''}>
                        <span class="toggle-slider"></span>
                    </label>
                </div>
            </div>

            <div class="form-group">
                <label>${t('prof.icon')}</label>
                <input type="hidden" id="prof-icon" value="${escHtml(icon)}">
                <div class="icon-grid">${iconGrid}</div>
            </div>

            <div class="form-group">
                <label>${t('prof.categories')}</label>
                <p class="text-sm text-muted">${t('prof.selectCategories')}</p>
                <div id="prof-cats" class="prof-cat-grid mt-1">${catCheckboxes}</div>
            </div>

            <div class="form-group">
                <label>${t('prof.devices')}</label>
                <div id="prof-devices">${deviceRows}</div>
                <button type="button" class="btn btn-outline btn-sm mt-1" onclick="addProfileDevice()">${t('prof.addDevice')}</button>
            </div>

            <div class="form-group">
                <label class="flex items-center gap-1">
                    <input type="checkbox" id="prof-safesearch" ${safeSearch ? 'checked' : ''}> ${t('prof.safeSearch')}
                </label>
                <p class="text-sm text-muted">${t('prof.safeSearchDesc')}</p>
            </div>

            <div class="form-group">
                <label>${t('prof.schedule')}</label>
                <p class="text-sm text-muted">${t('prof.scheduleDesc')}</p>
                <label class="flex items-center gap-1 mt-1">
                    <input type="checkbox" id="prof-sched-enabled" ${schedule.enabled ? 'checked' : ''} onchange="toggleSchedFields()"> ${t('prof.scheduleEnabled')}
                </label>
                <div id="prof-sched-fields" style="display:${schedule.enabled ? 'block' : 'none'}" class="mt-1">
                    <div class="form-row">
                        <div class="form-group"><label>${t('prof.weekdayHours')}</label>
                            <div class="flex items-center gap-1">
                                <input type="time" id="prof-wd-start" value="${escHtml(schedule.weekday_start || '08:00')}">
                                <span>—</span>
                                <input type="time" id="prof-wd-end" value="${escHtml(schedule.weekday_end || '21:00')}">
                            </div>
                        </div>
                        <div class="form-group"><label>${t('prof.weekendHours')}</label>
                            <div class="flex items-center gap-1">
                                <input type="time" id="prof-we-start" value="${escHtml(schedule.weekend_start || '09:00')}">
                                <span>—</span>
                                <input type="time" id="prof-we-end" value="${escHtml(schedule.weekend_end || '22:00')}">
                            </div>
                        </div>
                    </div>
                </div>
            </div>

            <div class="form-row">
                <div class="form-group">
                    <label>${t('prof.customBlacklist')}</label>
                    <p class="text-sm text-muted">${t('prof.blacklistDesc')}</p>
                    <textarea id="prof-blacklist" rows="3">${escHtml(blacklist)}</textarea>
                </div>
                <div class="form-group">
                    <label>${t('prof.customWhitelist')}</label>
                    <p class="text-sm text-muted">${t('prof.whitelistDesc')}</p>
                    <textarea id="prof-whitelist" rows="3">${escHtml(whitelist)}</textarea>
                </div>
            </div>

            <div class="btn-group mt-2">
                <button type="submit" class="btn btn-primary">${t('common.save')}</button>
                ${isEdit ? `<button type="button" class="btn btn-danger" onclick="deleteProfile(${jsArg(editId)})">${t('common.delete')}</button>` : ''}
            </div>
        </form>`;

        openModal(title, html);

        document.getElementById('prof-form').addEventListener('submit', async (e) => {
            e.preventDefault();
            await saveProfile(editId);
        });
    }).catch(err => showToast(err.message, 'error'));
}

function selectProfileIcon(el, key) {
    document.querySelectorAll('.icon-opt').forEach(opt => opt.classList.remove('selected'));
    el.classList.add('selected');
    document.getElementById('prof-icon').value = key;
}

function deviceRowHTML(idx, name, ip) {
    return `<div class="form-row prof-device-row" style="align-items:flex-end;margin-bottom:0.5rem">
        <div class="form-group" style="flex:1;margin-bottom:0">
            ${idx === 0 ? '<label>' + t('prof.deviceName') + '</label>' : ''}
            <input type="text" class="prof-dev-name" value="${escHtml(name || '')}" placeholder="${t('prof.deviceName')}">
        </div>
        <div class="form-group" style="flex:1;margin-bottom:0">
            ${idx === 0 ? '<label>' + t('prof.deviceIP') + '</label>' : ''}
            <input type="text" class="prof-dev-ip" value="${escHtml(ip || '')}" placeholder="${t('prof.deviceIP')}">
        </div>
        <div style="padding-bottom:0.1rem">
            <button type="button" class="btn btn-danger btn-sm" onclick="this.closest('.prof-device-row').remove()">x</button>
        </div>
    </div>`;
}

function addProfileDevice() {
    const container = document.getElementById('prof-devices');
    const idx = container.querySelectorAll('.prof-device-row').length;
    container.insertAdjacentHTML('beforeend', deviceRowHTML(idx, '', ''));
}

function toggleSchedFields() {
    const enabled = document.getElementById('prof-sched-enabled').checked;
    document.getElementById('prof-sched-fields').style.display = enabled ? 'block' : 'none';
}

async function saveProfile(editId) {
    const name = document.getElementById('prof-name').value.trim();
    const icon = document.getElementById('prof-icon').value;
    const enabled = document.getElementById('prof-enabled').checked;
    const safeSearch = document.getElementById('prof-safesearch').checked;

    // Collect categories
    const cats = [];
    document.querySelectorAll('.prof-cat-cb:checked').forEach(cb => cats.push(cb.value));

    // Collect devices
    const devices = [];
    document.querySelectorAll('.prof-device-row').forEach(row => {
        const dname = row.querySelector('.prof-dev-name').value.trim();
        const dip = row.querySelector('.prof-dev-ip').value.trim();
        if (dip) devices.push({ name: dname, ip: dip });
    });

    // Schedule
    const schedEnabled = document.getElementById('prof-sched-enabled').checked;
    let schedule = null;
    if (schedEnabled) {
        schedule = {
            enabled: true,
            weekday_start: document.getElementById('prof-wd-start').value,
            weekday_end: document.getElementById('prof-wd-end').value,
            weekend_start: document.getElementById('prof-we-start').value,
            weekend_end: document.getElementById('prof-we-end').value,
        };
    }

    // Custom lists
    const blacklist = document.getElementById('prof-blacklist').value.split('\n').map(d => d.trim()).filter(d => d);
    const whitelist = document.getElementById('prof-whitelist').value.split('\n').map(d => d.trim()).filter(d => d);

    const body = {
        name, icon, enabled, safe_search: safeSearch,
        blocked_categories: cats,
        devices,
        schedule,
        custom_blacklist: blacklist,
        custom_whitelist: whitelist,
    };

    try {
        if (editId) {
            await API.put('/api/profiles/' + editId, body);
            showToast(t('prof.updated'), 'success');
        } else {
            await API.post('/api/profiles', body);
            showToast(t('prof.created'), 'success');
        }
        closeModal();
        renderProfiles();
    } catch (err) {
        showToast(err.message, 'error');
    }
}

async function deleteProfile(id) {
    if (!confirm(t('prof.deleteConfirm'))) return;
    try {
        await API.delete('/api/profiles/' + id);
        showToast(t('prof.deleted'), 'success');
        closeModal();
        renderProfiles();
    } catch (err) {
        showToast(err.message, 'error');
    }
}
