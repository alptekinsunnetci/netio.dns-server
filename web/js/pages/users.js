async function renderUsers() {
    const el = document.getElementById('page-content');
    el.innerHTML = `
        <div class="page-header"><h1>${t('users.title')}</h1>
            <button class="btn btn-primary" onclick="showCreateUserModal()">${t('users.newUser')}</button>
        </div>
        <div id="users-list">${t('common.loading')}</div>`;
    try {
        const users = await API.get('/api/users');
        document.getElementById('users-list').innerHTML = renderTable(
            [
                {label: t('users.username'), key:'username'},
                {label: t('users.role'), render: r => `<span class="badge ${r.role==='admin'?'badge-warning':'badge-info'}">${escHtml(r.role === 'admin' ? t('users.roleAdmin') : t('users.roleUser'))}</span>${r.totp_enabled ? ' <span class="badge badge-success">2FA</span>' : ''}`},
                {label: t('users.zones'), render: r => r.role === 'admin' ? '<span class="text-muted">' + t('users.allAdmin') + '</span>' : (r.zones && r.zones.length > 0 ? r.zones.map(z=>'<code>'+escHtml(z)+'</code>').join(' ') : '<span class="text-muted">' + t('users.noZones') + '</span>')},
                {label: t('users.created'), render: r => escHtml(new Date(r.created_at).toLocaleDateString(i18n.lang))},
                {label: t('common.actions'), render: r => `<div class="btn-group">
                    <button class="btn btn-sm btn-outline" onclick="showEditUserModal(${jsArg(r.id)})">${t('common.edit')}</button>
                    <button class="btn btn-sm btn-danger" onclick="deleteUser(${jsArg(r.id)})">${t('common.delete')}</button>
                </div>`},
            ],
            users
        );
    } catch (err) {
        document.getElementById('users-list').innerHTML = '<div class="error-msg">' + escHtml(err.message) + '</div>';
    }
}

function showCreateUserModal() {
    openModal(t('users.createUser'), `
        <form id="user-form">
            <div class="form-group"><label>${t('users.username')}</label><input type="text" id="uf-username" required></div>
            <div class="form-group"><label>${t('users.password')}</label><input type="password" id="uf-password" required minlength="8" maxlength="72" autocomplete="new-password"><small class="text-muted">${t('users.passwordRule')}</small></div>
            <div class="form-group"><label>${t('users.role')}</label>
                <select id="uf-role"><option value="user">${t('users.roleUser')}</option><option value="admin">${t('users.roleAdmin')}</option></select>
            </div>
            <div class="form-group"><label>${t('users.zonesLabel')}</label><input type="text" id="uf-zones" placeholder="example.com., test.net."></div>
            <button type="submit" class="btn btn-primary btn-block">${t('users.createBtn')}</button>
        </form>
    `);
    document.getElementById('user-form').addEventListener('submit', async (e) => {
        e.preventDefault();
        try {
            const zones = document.getElementById('uf-zones').value.split(',').map(s=>s.trim()).filter(Boolean);
            await API.post('/api/users', {
                username: document.getElementById('uf-username').value,
                password: document.getElementById('uf-password').value,
                role: document.getElementById('uf-role').value,
                zones: zones,
            });
            closeModal();
            showToast(t('users.userCreated'), 'success');
            renderUsers();
        } catch (err) { showToast(err.message, 'error'); }
    });
}

async function showEditUserModal(id) {
    const users = await API.get('/api/users');
    const user = users.find(u => u.id === id);
    if (!user) return showToast(t('users.notFound'), 'error');

    openModal(t('users.editUser'), `
        <form id="user-form">
            <div class="form-group"><label>${t('users.username')}</label><input type="text" id="uf-username" value="${escHtml(user.username)}" required></div>
            <div class="form-group"><label>${t('users.passwordKeep')}</label><input type="password" id="uf-password" minlength="8" maxlength="72" autocomplete="new-password"></div>
            <div class="form-group"><label>${t('users.role')}</label>
                <select id="uf-role"><option value="user" ${user.role==='user'?'selected':''}>${t('users.roleUser')}</option><option value="admin" ${user.role==='admin'?'selected':''}>${t('users.roleAdmin')}</option></select>
            </div>
            <div class="form-group"><label>${t('users.zonesLabel')}</label><input type="text" id="uf-zones" value="${escHtml((user.zones||[]).join(', '))}"></div>
            <button type="submit" class="btn btn-primary btn-block">${t('users.updateBtn')}</button>
        </form>
    `);
    document.getElementById('user-form').addEventListener('submit', async (e) => {
        e.preventDefault();
        try {
            const zones = document.getElementById('uf-zones').value.split(',').map(s=>s.trim()).filter(Boolean);
            await API.put('/api/users/' + encodeURIComponent(id), {
                username: document.getElementById('uf-username').value,
                password: document.getElementById('uf-password').value,
                role: document.getElementById('uf-role').value,
                zones: zones,
            });
            closeModal();
            showToast(t('users.userUpdated'), 'success');
            renderUsers();
        } catch (err) { showToast(err.message, 'error'); }
    });
}

async function deleteUser(id) {
    if (!confirm(t('users.deleteConfirm'))) return;
    try {
        await API.del('/api/users/' + encodeURIComponent(id));
        showToast(t('users.userDeleted'), 'success');
        renderUsers();
    } catch (err) { showToast(err.message, 'error'); }
}
