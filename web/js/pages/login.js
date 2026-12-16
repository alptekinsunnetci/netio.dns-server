function initLogin() {
    const form = document.getElementById('login-form');
    if (!form || form._loginBound) return;
    form._loginBound = true;
    form.addEventListener('submit', async (e) => {
        e.preventDefault();
        const errEl = document.getElementById('login-error');
        errEl.style.display = 'none';
        try {
            const payload = {
                username: document.getElementById('login-username').value,
                password: document.getElementById('login-password').value,
            };
            // Include TOTP code if the input exists
            const totpInput = document.getElementById('login-totp');
            if (totpInput && totpInput.value) {
                payload.totp_code = totpInput.value;
            }
            const data = await API.post('/api/auth/login', payload);
            // If TOTP is required, show the TOTP input
            if (data.totp_required) {
                showTOTPInput();
                return;
            }
            API.setAuth(data.token, data.user);
            if (data.force_password_change) {
                App.showMain();
                App.navigate('profile');
                showToast(t('login.forcePasswordChange'), 'warning');
                return;
            }
            App.buildNav();
            App.start();
        } catch (err) {
            errEl.textContent = err.message;
            errEl.style.display = 'block';
        }
    });
}

function showTOTPInput() {
    const form = document.getElementById('login-form');
    if (document.getElementById('login-totp')) return;
    const btn = form.querySelector('button[type="submit"]');
    const div = document.createElement('div');
    div.className = 'form-group';
    div.innerHTML = `<label data-i18n="login.totpCode">${t('login.totpCode')}</label>
        <input type="text" id="login-totp" maxlength="6" placeholder="000000" required autocomplete="one-time-code">`;
    form.insertBefore(div, btn);
    btn.textContent = t('login.verify');
    document.getElementById('login-totp').focus();
}
