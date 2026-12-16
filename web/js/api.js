// Global HTML escape utility
function escHtml(str) {
    if (str === null || str === undefined) return '';
    return String(str)
        .replace(/&/g, '&amp;')
        .replace(/</g, '&lt;')
        .replace(/>/g, '&gt;')
        .replace(/"/g, '&quot;')
        .replace(/'/g, '&#39;');
}
const escapeHtml = escHtml;

// jsArg renders a value as a JavaScript literal that is safe inside an
// HTML attribute, e.g. onclick="openZone(${jsArg(name)})".
function jsArg(value) {
    return escHtml(JSON.stringify(value === undefined ? null : value));
}

// API client with auth token management
const API = {
    token: localStorage.getItem('token'),
    user: (() => { try { return JSON.parse(localStorage.getItem('user') || 'null'); } catch (e) { return null; } })(),

    setAuth(token, user) {
        this.token = token;
        if (user) this.user = user;
        localStorage.setItem('token', token);
        if (user) localStorage.setItem('user', JSON.stringify(user));
    },

    clearAuth() {
        this.token = null;
        this.user = null;
        localStorage.removeItem('token');
        localStorage.removeItem('user');
    },

    isAdmin() { return this.user && this.user.role === 'admin'; },
    isLoggedIn() { return !!this.token; },

    async request(method, path, body, opts2 = {}) {
        const controller = new AbortController();
        const timeoutId = setTimeout(() => controller.abort(), opts2.timeout || 30000);
        const opts = { method, headers: {}, signal: controller.signal };
        if (this.token) opts.headers['Authorization'] = 'Bearer ' + this.token;
        if (body instanceof FormData) {
            opts.body = body;
        } else if (body !== undefined && body !== null) {
            opts.headers['Content-Type'] = 'application/json';
            opts.body = typeof body === 'string' ? body : JSON.stringify(body);
        }
        let resp;
        try {
            resp = await fetch(path, opts);
        } catch (err) {
            clearTimeout(timeoutId);
            if (err.name === 'AbortError') throw new Error(t('api.timeout'));
            throw new Error(t('api.networkError'));
        }
        clearTimeout(timeoutId);
        // A 401 on the login request means "wrong credentials", not an expired session.
        if (resp.status === 401 && !path.startsWith('/api/auth/login') && this.token) {
            this.clearAuth();
            App.navigate('login');
            throw new Error(t('api.sessionExpired'));
        }
        let data = null;
        const ct = resp.headers.get('Content-Type') || '';
        if (ct.includes('application/json')) {
            try { data = await resp.json(); } catch (e) { data = null; }
        } else if (opts2.raw) {
            if (!resp.ok) throw new Error(t('api.requestFailed') + ' (' + resp.status + ')');
            return resp;
        } else {
            const text = await resp.text();
            data = { error: text ? text.slice(0, 200) : '' };
        }
        if (!resp.ok) throw new Error((data && data.error) || (t('api.requestFailed') + ' (' + resp.status + ')'));
        return data;
    },

    get(path) { return this.request('GET', path); },
    post(path, body) { return this.request('POST', path, body); },
    put(path, body) { return this.request('PUT', path, body); },
    del(path) { return this.request('DELETE', path); },
    delete(path) { return this.request('DELETE', path); },

    // download fetches an authenticated file and saves it in the browser.
    async download(path, fallbackName) {
        const resp = await this.request('GET', path, null, { raw: true, timeout: 120000 });
        const blob = await resp.blob();
        let name = fallbackName;
        const cd = resp.headers.get('Content-Disposition') || '';
        const m = cd.match(/filename="?([^";]+)"?/);
        if (m) name = m[1];
        const url = URL.createObjectURL(blob);
        const a = document.createElement('a');
        a.href = url;
        a.download = name;
        document.body.appendChild(a);
        a.click();
        a.remove();
        setTimeout(() => URL.revokeObjectURL(url), 1000);
    },
};
