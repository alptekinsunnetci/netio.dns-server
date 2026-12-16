async function renderProfile() {
    const el = document.getElementById('page-content');
    const user = API.user;
    const roleLabel = user ? (user.role === 'admin' ? t('users.roleAdmin') : t('users.roleUser')) : '-';
    el.innerHTML = `
        <div class="page-header"><h1>${t('profile.title')}</h1></div>
        <div class="card">
            <div class="card-header"><h3>${t('profile.accountInfo')}</h3></div>
            <div style="font-size:0.9rem">
                <p><strong>${t('profile.username')}</strong> ${escHtml(user ? user.username : '-')}</p>
                <p class="mt-1"><strong>${t('profile.role')}</strong> <span class="badge ${user && user.role==='admin'?'badge-warning':'badge-info'}">${escHtml(roleLabel)}</span></p>
                ${user && user.zones && user.zones.length > 0 ? `<p class="mt-1"><strong>${t('profile.zones')}</strong> ${user.zones.map(z => '<code>' + escHtml(z) + '</code>').join(' ')}</p>` : ''}
            </div>
        </div>
        <div class="card">
            <div class="card-header"><h3>${t('profile.changePassword')}</h3></div>
            <form id="password-form">
                <div class="form-group"><label>${t('profile.currentPassword')}</label><input type="password" id="cp-old" required autocomplete="current-password"></div>
                <div class="form-group"><label>${t('profile.newPassword')}</label><input type="password" id="cp-new" required minlength="8" maxlength="72" autocomplete="new-password">
                    <small class="text-muted">${t('users.passwordRule')}</small></div>
                <div class="form-group"><label>${t('profile.confirmPassword')}</label><input type="password" id="cp-confirm" required autocomplete="new-password"></div>
                <button type="submit" class="btn btn-primary">${t('profile.changeBtn')}</button>
            </form>
        </div>
        <div class="card">
            <div class="card-header"><h3>${t('settings.twoFactor')}</h3></div>
            <p class="text-sm text-muted mb-1">${t('settings.twoFactorDesc')}</p>
            <div id="totp-section">${t('common.loading')}</div>
        </div>`;

    document.getElementById('password-form').addEventListener('submit', async (e) => {
        e.preventDefault();
        const newPass = document.getElementById('cp-new').value;
        if (newPass !== document.getElementById('cp-confirm').value) {
            return showToast(t('profile.noMatch'), 'error');
        }
        try {
            const res = await API.put('/api/profile/password', {
                old_password: document.getElementById('cp-old').value,
                new_password: newPass,
            });
            // Changing the password revokes older tokens; keep this session alive.
            if (res && res.token) API.setAuth(res.token);
            showToast(t('profile.changed'), 'success');
            document.getElementById('password-form').reset();
        } catch (err) { showToast(err.message, 'error'); }
    });

    renderTOTPSection();
}

async function renderTOTPSection() {
    const section = document.getElementById('totp-section');
    if (!section) return;
    let status = { enabled: false };
    try { status = await API.get('/api/auth/totp/status'); } catch (e) { /* keep default */ }
    section.innerHTML = `
        <p class="toggle-status ${status.enabled ? 'on' : 'off'}">${status.enabled ? t('settings.totpEnabled') : t('settings.totpDisabled')}</p>
        ${status.enabled
            ? `<button class="btn btn-danger btn-sm mt-1" onclick="disableTOTP()">${t('settings.totpDisable')}</button>`
            : `<button class="btn btn-primary btn-sm mt-1" onclick="setupTOTP()">${t('settings.totpSetup')}</button>`}`;
}

async function setupTOTP() {
    try {
        const data = await API.post('/api/auth/totp/setup');
        const section = document.getElementById('totp-section');
        section.innerHTML = `
            <p class="text-sm mb-1">${t('settings.totpScanQR')}</p>
            <div class="form-group"><label>${t('settings.totpSecret')}</label>
                <div class="totp-secret">${escHtml((data.secret || '').replace(/(.{4})/g, '$1 ').trim())}</div></div>
            <div class="form-group"><label>otpauth URI</label>
                <code style="word-break:break-all;display:block;font-size:0.75rem">${escHtml(data.uri)}</code></div>
            <div class="form-group">
                <label>${t('settings.totpEnterCode')}</label>
                <input type="text" id="totp-code" maxlength="6" inputmode="numeric" autocomplete="one-time-code" placeholder="000000" style="width:150px">
            </div>
            <button class="btn btn-primary btn-sm" onclick="confirmTOTP()">${t('settings.totpConfirm')}</button>`;
    } catch (err) { showToast(err.message, 'error'); }
}

async function confirmTOTP() {
    const code = document.getElementById('totp-code')?.value?.trim();
    if (!code) return;
    try {
        await API.post('/api/auth/totp/enable', { code });
        showToast(t('settings.totpSuccess'), 'success');
        renderTOTPSection();
    } catch (err) { showToast(err.message, 'error'); }
}

async function disableTOTP() {
    const code = prompt(t('settings.totpEnterDisableCode'));
    if (!code) return;
    try {
        await API.post('/api/auth/totp/disable', { code: code.trim() });
        showToast(t('settings.totpDisableSuccess'), 'success');
        renderTOTPSection();
    } catch (err) { showToast(err.message, 'error'); }
}
