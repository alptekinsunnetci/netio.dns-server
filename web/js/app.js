// Theme manager
const Theme = {
    init() {
        const saved = localStorage.getItem('theme') || 'dark';
        this.apply(saved);
    },
    apply(theme) {
        document.documentElement.setAttribute('data-theme', theme);
        localStorage.setItem('theme', theme);
        document.querySelectorAll('.theme-toggle-btn .nav-icon').forEach(el => {
            el.className = 'nav-icon ' + (theme === 'dark' ? 'icon-sun' : 'icon-moon');
        });
    },
    toggle() {
        const current = document.documentElement.getAttribute('data-theme') || 'dark';
        this.apply(current === 'dark' ? 'light' : 'dark');
    }
};

const App = {
    currentPage: null,
    currentParam: null,
    version: '',

    routes: {
        'dashboard':    { render: renderDashboard, labelKey: 'nav.dashboard', icon: 'icon-dashboard', section: 'main' },
        'zones':        { render: renderZones, labelKey: 'nav.zones', icon: 'icon-zones', section: 'dns' },
        'templates':    { render: renderTemplates, labelKey: 'nav.templates', icon: 'icon-templates', section: 'dns', admin: true },
        'blocklist':    { render: renderBlocklist, labelKey: 'nav.blocklist', icon: 'icon-shield', section: 'security', admin: true },
        'profiles':     { render: renderProfiles, labelKey: 'nav.profiles', icon: 'icon-family', section: 'security', admin: true },
        'querylog':     { render: renderQueryLog, labelKey: 'nav.querylog', icon: 'icon-querylog', section: 'monitoring', admin: true },
        'cache':        { render: renderCache, labelKey: 'nav.cache', icon: 'icon-cache', section: 'monitoring', admin: true },
        'lookup':       { render: renderLookup, labelKey: 'nav.lookup', icon: 'icon-lookup', section: 'tools' },
        'help':         { render: renderHelp, labelKey: 'nav.help', icon: 'icon-help', section: 'tools' },
        'users':        { render: renderUsers, labelKey: 'nav.users', icon: 'icon-users', section: 'admin', admin: true },
        'cluster':      { render: renderCluster, labelKey: 'nav.cluster', icon: 'icon-cluster', section: 'admin', admin: true },
        'settings':     { render: renderSettings, labelKey: 'nav.settings', icon: 'icon-settings', section: 'admin', admin: true },
        'profile':      { render: renderProfile, labelKey: 'nav.profile', icon: 'icon-profile', section: 'account' },
    },

    init() {
        Theme.init();
        i18n.init();
        window.addEventListener('popstate', () => this.routeFromHash());
        this.loadVersion();
        if (!API.isLoggedIn()) {
            this.showLogin();
            return;
        }
        this.showMain();
        this.buildNav();
        this.start();
    },

    // start opens the page named in the URL hash (deep link / refresh), or the dashboard.
    start() {
        const r = this.parseHash();
        this.navigate(r ? r.page : 'dashboard', r ? r.param : undefined, { replace: true });
    },

    hashFor(page, param) {
        if (page === 'zone-detail' && param) return '#/zone/' + encodeURIComponent(param);
        return '#/' + page;
    },

    parseHash() {
        const m = (location.hash || '').match(/^#\/([^/?]+)(?:\/(.+))?$/);
        if (!m) return null;
        try {
            if (m[1] === 'zone' && m[2]) return { page: 'zone-detail', param: decodeURIComponent(m[2]) };
        } catch (e) { return null; }
        return { page: m[1] };
    },

    routeFromHash() {
        if (!API.isLoggedIn()) return;
        const r = this.parseHash() || { page: 'dashboard' };
        if (r.page === this.currentPage && (r.param || null) === (this.currentParam || null)) return;
        this.navigate(r.page, r.param, { fromHistory: true });
    },

    async loadVersion() {
        try {
            const v = await API.get('/api/version');
            this.version = v.version || '';
            if (!this.version) return;
            ['sidebar-version', 'login-version'].forEach(id => {
                const el = document.getElementById(id);
                if (el) el.textContent = 'netio.dns-server ' + this.version;
            });
        } catch (e) { /* optional */ }
    },

    setHash(page, param, opts) {
        if (opts && opts.fromHistory) return;
        const h = this.hashFor(page, param);
        if (location.hash === h) return;
        if (opts && opts.replace) history.replaceState(null, '', h);
        else history.pushState(null, '', h);
    },

    setTitle(label) {
        document.title = label ? label + ' · netio.dns-server' : 'netio.dns-server';
    },

    showLogin() {
        document.getElementById('login-page').style.display = 'flex';
        document.getElementById('main-layout').style.display = 'none';
        i18n.translateStatic();
        initLogin();
    },

    showMain() {
        document.getElementById('login-page').style.display = 'none';
        document.getElementById('main-layout').style.display = 'flex';
        this.buildNav();
        document.getElementById('user-info').textContent = API.user ? API.user.username : '';
        document.getElementById('logout-btn').onclick = () => {
            API.clearAuth();
            location.reload();
        };
        // Inject lang selectors
        const sidebarLang = document.getElementById('sidebar-lang-select');
        const mobileLang = document.getElementById('mobile-lang-select');
        const headerLang = document.getElementById('header-lang-select');
        if (sidebarLang) sidebarLang.innerHTML = i18n.buildSelector();
        if (mobileLang) mobileLang.innerHTML = i18n.buildSelector();
        if (headerLang) headerLang.innerHTML = i18n.buildSelector();
        i18n.translateStatic();
    },

    buildNav() {
        const menu = document.getElementById('nav-menu');
        menu.innerHTML = '';
        const sectionKeys = { main: 'nav.section.main', dns: 'nav.section.dns', security: 'nav.section.security', monitoring: 'nav.section.monitoring', tools: 'nav.section.tools', admin: 'nav.section.admin', account: 'nav.section.account' };
        const addedSections = {};

        for (const [key, route] of Object.entries(this.routes)) {
            if (route.admin && !API.isAdmin()) continue;

            if (!addedSections[route.section]) {
                const li = document.createElement('li');
                li.className = 'nav-section';
                li.textContent = t(sectionKeys[route.section] || route.section);
                menu.appendChild(li);
                addedSections[route.section] = true;
            }

            const li = document.createElement('li');
            li.innerHTML = `<a href="#/${key}" data-page="${key}"><span class="nav-icon ${route.icon}"></span> ${t(route.labelKey)}</a>`;
            li.querySelector('a').addEventListener('click', (e) => {
                e.preventDefault();
                this.navigate(key);
            });
            menu.appendChild(li);
        }
    },

    navigate(page, param, opts) {
        closeSidebarOnMobile();

        if (page === 'login') {
            this.showLogin();
            return;
        }

        if (!API.isLoggedIn()) {
            this.showLogin();
            return;
        }

        if (document.getElementById('main-layout').style.display === 'none') {
            this.showMain();
        }

        const headerTitle = document.getElementById('header-page-title');
        const mobileTitle = document.getElementById('mobile-page-title');

        // Special case: zone-detail with parameter
        if (page === 'zone-detail' && param) {
            this.currentPage = 'zone-detail';
            this.currentParam = param;
            this.updateActiveNav('zones');
            if (headerTitle) headerTitle.textContent = param;
            if (mobileTitle) mobileTitle.textContent = param;
            this.setHash(page, param, opts);
            this.setTitle(param);
            renderZoneDetail(param);
            return;
        }

        let route = this.routes[page];
        if (!route || (route.admin && !API.isAdmin())) {
            // Unknown or forbidden page (e.g. a stale deep link): fall back to the dashboard.
            page = 'dashboard';
            route = this.routes[page];
            opts = Object.assign({}, opts, { replace: true, fromHistory: false });
        }

        this.currentPage = page;
        this.currentParam = null;
        this.updateActiveNav(page);
        const label = t(route.labelKey);
        if (headerTitle) headerTitle.textContent = label;
        if (mobileTitle) mobileTitle.textContent = label;
        this.setHash(page, null, opts);
        this.setTitle(label);
        route.render();
    },

    rerender() {
        if (!API.isLoggedIn()) {
            this.showLogin();
            return;
        }
        this.buildNav();
        i18n.translateStatic();
        // Update header title and mobile title
        const headerTitle = document.getElementById('header-page-title');
        const mobileTitle = document.getElementById('mobile-page-title');
        if (this.currentPage) {
            let title = '';
            if (this.currentPage === 'zone-detail' && this.currentParam) {
                title = this.currentParam;
            } else if (this.routes[this.currentPage]) {
                title = t(this.routes[this.currentPage].labelKey);
            }
            if (headerTitle) headerTitle.textContent = title;
            if (mobileTitle) mobileTitle.textContent = title;
            this.setTitle(title);
        }
        // Update header lang selector
        const headerLang = document.getElementById('header-lang-select');
        if (headerLang) headerLang.innerHTML = i18n.buildSelector();
        // Re-render current page
        if (this.currentPage === 'zone-detail' && this.currentParam) {
            renderZoneDetail(this.currentParam);
        } else if (this.currentPage && this.routes[this.currentPage]) {
            this.routes[this.currentPage].render();
        }
        this.updateActiveNav(this.currentPage === 'zone-detail' ? 'zones' : this.currentPage);
    },

    updateActiveNav(page) {
        document.querySelectorAll('#nav-menu a').forEach(a => a.classList.remove('active'));
        const active = document.querySelector(`#nav-menu a[data-page="${page}"]`);
        if (active) active.classList.add('active');
    }
};

// Mobile sidebar toggle
function toggleSidebar() {
    const sidebar = document.getElementById('sidebar');
    const overlay = document.getElementById('sidebar-overlay');
    if (!sidebar || !overlay) return;
    const isOpen = sidebar.classList.contains('open');
    if (isOpen) {
        sidebar.classList.remove('open');
        overlay.classList.remove('active');
    } else {
        sidebar.classList.add('open');
        overlay.classList.add('active');
    }
}

function closeSidebarOnMobile() {
    if (window.innerWidth <= 768) {
        const sidebar = document.getElementById('sidebar');
        const overlay = document.getElementById('sidebar-overlay');
        if (sidebar) sidebar.classList.remove('open');
        if (overlay) overlay.classList.remove('active');
    }
}

// Start the app
document.addEventListener('DOMContentLoaded', () => App.init());
