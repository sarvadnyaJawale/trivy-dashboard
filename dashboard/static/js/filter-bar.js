/**
 * FilterBar — progressive-disclosure filter engine.
 *
 * Renders a compact row of default filters with an "Add Filter" dropdown
 * for on-demand extras. Driven entirely by a declarative config; each
 * view supplies its own config object from filter-configs.js.
 */

'use strict';

class FilterBar {
    constructor(opts) {
        this._container = typeof opts.container === 'string'
            ? document.querySelector(opts.container) : opts.container;
        this._config = opts.config;
        this._storageKey = opts.storageKey || '';
        this._prefix = opts.prefix || '';
        this._onApply = opts.onApply || (() => {});
        this._onChange = opts.onChange || null;
        this._autoApply = opts.autoApply || false;
        this._cascadeOpts = opts.cascade || null;
        this._flatpickrInstance = null;
        this._dropdownOpen = false;
        this._apiData = null;
        this._visibleKeys = this._loadVisible();
        this._boundCloseDropdown = (e) => this._onDocClick(e);
    }

    /* ── public ────────────────────────────────────────────────── */

    init(apiData) {
        this._apiData = apiData || {};
        this._render();
        this._populateAll();
    }

    getParams() {
        const params = {};
        for (const f of this._config.filters) {
            if (!this._visibleKeys.includes(f.key)) continue;
            const el = this._el(f.key);
            if (!el) continue;

            if (f.type === 'daterange') {
                if (this._flatpickrInstance && this._flatpickrInstance.selectedDates.length === 2) {
                    params.from_date = this._fmtYMD(this._flatpickrInstance.selectedDates[0]);
                    params.to_date = this._fmtYMD(this._flatpickrInstance.selectedDates[1]);
                } else {
                    const presets = this._container.querySelector('.fb-period-presets .btn.active');
                    const days = presets ? presets.dataset.days : '';
                    if (days) params.days = days;
                }
                continue;
            }
            if (f.type === 'datalist') {
                const v = el.value.trim();
                if (v && f.lookup) {
                    params[f.param] = f.lookup(v);
                } else if (v) {
                    params[f.param] = v;
                }
                continue;
            }
            const val = el.value;
            if (val) params[f.param] = val;
        }
        return params;
    }

    hasDaterange() {
        return this._visibleKeys.includes('daterange');
    }

    reset() {
        this._visibleKeys = [...this._config.defaults];
        this._clearStorage();
        this._render();
        this._populateAll();
        this._onApply(this.getParams());
    }

    destroy() {
        if (this._flatpickrInstance) this._flatpickrInstance.destroy();
        if (this._portalDropdown) { this._portalDropdown.remove(); this._portalDropdown = null; }
        document.removeEventListener('click', this._boundCloseDropdown, true);
        if (this._container) this._container.innerHTML = '';
    }

    setFilter(key, value) {
        this._addFilter(key);
        const el = this._el(key);
        if (el) el.value = value;
    }

    /* ── render ────────────────────────────────────────────────── */

    _render() {
        document.removeEventListener('click', this._boundCloseDropdown, true);
        this._dropdownOpen = false;
        if (this._portalDropdown) { this._portalDropdown.remove(); this._portalDropdown = null; }
        if (this._flatpickrInstance) { this._flatpickrInstance.destroy(); this._flatpickrInstance = null; }

        const wrap = document.createElement('div');
        wrap.className = 'filter-bar';
        wrap.setAttribute('data-scanner', this._config.scannerId || 'trivy');

        const items = document.createElement('div');
        items.className = 'filter-bar-items';

        for (const key of this._visibleKeys) {
            const f = this._config.filters.find(x => x.key === key);
            if (!f) continue;
            items.appendChild(this._renderItem(f, !this._config.defaults.includes(key)));
        }
        wrap.appendChild(items);

        const actions = document.createElement('div');
        actions.className = 'filter-bar-actions';

        const hiddenCount = this._config.filters.filter(f => !this._visibleKeys.includes(f.key)).length;
        if (hiddenCount > 0) {
            const addBtn = document.createElement('button');
            addBtn.type = 'button';
            addBtn.className = 'filter-bar-add';
            addBtn.innerHTML = '<i class="fas fa-plus-circle"></i> Add Filter <span class="filter-bar-add-count">' + hiddenCount + '</span>';
            addBtn.addEventListener('click', (e) => { e.stopPropagation(); this._toggleDropdown(); });

            const ddWrap = document.createElement('div');
            ddWrap.className = 'filter-bar-add-wrap';
            ddWrap.appendChild(addBtn);
            actions.appendChild(ddWrap);
        }

        const applyBtn = document.createElement('button');
        applyBtn.type = 'button';
        applyBtn.className = 'filter-bar-apply btn btn-sm btn-primary';
        applyBtn.innerHTML = '<i class="fas fa-paper-plane"></i> Apply';
        applyBtn.addEventListener('click', () => this._onApply(this.getParams()));

        const resetBtn = document.createElement('button');
        resetBtn.type = 'button';
        resetBtn.className = 'filter-bar-reset btn btn-sm btn-outline-secondary';
        resetBtn.innerHTML = '<i class="fas fa-undo"></i> Reset';
        resetBtn.addEventListener('click', () => this.reset());

        actions.appendChild(applyBtn);
        actions.appendChild(resetBtn);
        wrap.appendChild(actions);

        this._container.innerHTML = '';
        this._container.appendChild(wrap);

        document.addEventListener('click', this._boundCloseDropdown, true);
    }

    _renderItem(f, isAdded) {
        const item = document.createElement('div');
        item.className = 'filter-bar-item' + (isAdded ? ' filter-bar-item--added' : '');
        item.dataset.key = f.key;

        const labelWrap = document.createElement('div');
        labelWrap.className = 'filter-bar-label';

        const labelText = document.createElement('span');
        labelText.textContent = f.label;
        labelWrap.appendChild(labelText);

        if (isAdded) {
            const dismiss = document.createElement('button');
            dismiss.type = 'button';
            dismiss.className = 'filter-bar-dismiss';
            dismiss.setAttribute('aria-label', 'Remove ' + f.label + ' filter');
            dismiss.innerHTML = '&times;';
            dismiss.addEventListener('click', () => this._removeFilter(f.key));
            labelWrap.appendChild(dismiss);
        }
        item.appendChild(labelWrap);

        if (f.type === 'daterange') {
            item.classList.add('filter-bar-item--daterange');
            item.appendChild(this._renderDaterange(f));
        } else if (f.type === 'datalist') {
            item.appendChild(this._renderDatalist(f));
        } else if (f.type === 'text') {
            item.appendChild(this._renderText(f));
        } else {
            item.appendChild(this._renderSelect(f));
        }
        return item;
    }

    _renderSelect(f) {
        const sel = document.createElement('select');
        sel.id = this._elId(f.key);
        sel.className = 'form-select form-select-sm searchable-select';
        sel.innerHTML = '<option value="">' + this._esc(f.placeholder || 'All') + '</option>';
        if (this._autoApply) sel.addEventListener('change', () => this._fireChange());
        return sel;
    }

    _renderText(f) {
        const inp = document.createElement('input');
        inp.type = 'text';
        inp.id = this._elId(f.key);
        inp.className = 'form-control form-control-sm';
        inp.placeholder = f.placeholder || '';
        if (this._autoApply) {
            let timer;
            inp.addEventListener('input', () => { clearTimeout(timer); timer = setTimeout(() => this._fireChange(), 400); });
        }
        return inp;
    }

    _renderDatalist(f) {
        const frag = document.createDocumentFragment();
        const inp = document.createElement('input');
        inp.id = this._elId(f.key);
        inp.className = 'form-control form-control-sm';
        inp.setAttribute('list', this._elId(f.key) + '-list');
        inp.placeholder = f.placeholder || 'Search...';
        inp.autocomplete = 'off';
        frag.appendChild(inp);
        const dl = document.createElement('datalist');
        dl.id = this._elId(f.key) + '-list';
        frag.appendChild(dl);
        return frag;
    }

    _renderDaterange(f) {
        const wrap = document.createElement('div');
        wrap.className = 'filter-bar-daterange';

        const inp = document.createElement('input');
        inp.id = this._elId(f.key);
        inp.className = 'form-control form-control-sm';
        inp.placeholder = 'Custom range...';
        inp.readOnly = true;
        inp.style.cssText = 'width:150px;font-size:12px;';

        const presets = document.createElement('div');
        presets.className = 'btn-group btn-group-sm fb-period-presets';
        const presetDays = f.presets || [
            { label: '7d', days: '7' },
            { label: '30d', days: '30', active: true },
            { label: '90d', days: '90' },
            { label: 'All', days: '' },
        ];
        for (const p of presetDays) {
            const btn = document.createElement('button');
            btn.type = 'button';
            btn.className = 'btn btn-outline-secondary btn-xs' + (p.active ? ' active' : '');
            btn.dataset.days = p.days;
            btn.textContent = p.label;
            btn.addEventListener('click', () => {
                presets.querySelectorAll('.btn').forEach(b => b.classList.remove('active'));
                btn.classList.add('active');
                if (this._flatpickrInstance) this._flatpickrInstance.clear();
                this._fireChange();
            });
            presets.appendChild(btn);
        }

        wrap.appendChild(inp);
        wrap.appendChild(presets);

        requestAnimationFrame(() => {
            if (typeof flatpickr !== 'undefined' && document.getElementById(this._elId(f.key))) {
                this._flatpickrInstance = flatpickr('#' + this._elId(f.key), {
                    mode: 'range',
                    dateFormat: 'Y-m-d',
                    onChange: (dates) => {
                        const presetsEl = this._container.querySelector('.fb-period-presets');
                        if (presetsEl) presetsEl.querySelectorAll('.btn').forEach(b => b.classList.remove('active'));
                        if (dates.length === 2) this._fireChange();
                    },
                });
            }
        });
        return wrap;
    }

    /* ── dropdown (portal to body — escapes overflow clipping) ── */

    _buildDropdown() {
        if (this._portalDropdown) {
            this._portalDropdown.remove();
            this._portalDropdown = null;
        }

        const dd = document.createElement('div');
        dd.className = 'filter-bar-portal';
        dd.style.cssText = 'position:fixed;z-index:1050;overflow-y:auto;max-height:420px;min-width:260px;background:var(--surface-elevated,#fff);border:1px solid var(--border-glass-strong,#D1D5DB);border-radius:8px;box-shadow:var(--shadow-elevated);padding:8px 0;';

        const search = document.createElement('input');
        search.type = 'text';
        search.style.cssText = 'width:calc(100% - 16px);margin:4px 8px 8px;padding:6px 10px;font-size:0.78rem;border:1px solid var(--input-border,#D1D5DB);border-radius:6px;background:var(--input-bg,#fff);color:var(--input-text,#374151);outline:none;';
        search.placeholder = 'Search filters...';
        search.addEventListener('input', () => this._filterDropdownItems(search.value));
        search.addEventListener('click', (e) => e.stopPropagation());
        dd.appendChild(search);

        const list = document.createElement('div');

        const groups = {};
        for (const f of this._config.filters) {
            if (this._visibleKeys.includes(f.key)) continue;
            const g = f.group || 'other';
            if (!groups[g]) groups[g] = [];
            groups[g].push(f);
        }

        const groupLabels = {
            ownership: 'Ownership', infra: 'Infrastructure', compliance: 'Compliance',
            threat_intel: 'Threat Intel', cicd: 'CI/CD', time: 'Time', other: 'Other',
        };

        const groupOrder = ['ownership', 'infra', 'compliance', 'threat_intel', 'cicd', 'time', 'other'];
        let totalItems = 0;
        for (const gKey of groupOrder) {
            const items = groups[gKey];
            if (!items || items.length === 0) continue;
            const header = document.createElement('div');
            header.style.cssText = 'padding:4px 14px;font-size:0.68rem;font-weight:700;text-transform:uppercase;letter-spacing:0.5px;color:var(--text-secondary,#6B7280);';
            header.textContent = groupLabels[gKey] || gKey;
            header.dataset.group = gKey;
            list.appendChild(header);
            for (const f of items) {
                const row = document.createElement('button');
                row.type = 'button';
                row.className = 'filter-bar-portal-item';
                row.dataset.filterLabel = f.label.toLowerCase();
                row.dataset.filterGroup = gKey;
                row.innerHTML = '<i class="fas fa-plus-circle" style="opacity:0.4;font-size:0.65rem;margin-right:4px"></i>' + this._esc(f.label);
                row.addEventListener('click', (e) => { e.stopPropagation(); this._addFilter(f.key); });
                list.appendChild(row);
                totalItems++;
            }
        }

        if (totalItems === 0) {
            const empty = document.createElement('div');
            empty.style.cssText = 'padding:12px 14px;font-size:0.8rem;color:var(--text-muted);text-align:center;';
            empty.textContent = 'All filters visible';
            list.appendChild(empty);
        }

        dd.appendChild(list);
        document.body.appendChild(dd);
        this._portalDropdown = dd;
        return dd;
    }

    _filterDropdownItems(query) {
        const dd = this._portalDropdown;
        if (!dd) return;
        const q = query.toLowerCase().trim();
        const items = dd.querySelectorAll('.filter-bar-portal-item');
        const visibleGroups = new Set();
        items.forEach(item => {
            const match = !q || item.dataset.filterLabel.includes(q);
            item.style.display = match ? '' : 'none';
            if (match) visibleGroups.add(item.dataset.filterGroup);
        });
        dd.querySelectorAll('[data-group]').forEach(g => {
            g.style.display = visibleGroups.has(g.dataset.group) ? '' : 'none';
        });
    }

    _positionDropdown() {
        const dd = this._portalDropdown;
        const anchor = this._container.querySelector('.filter-bar-add');
        if (!dd || !anchor) return;
        const rect = anchor.getBoundingClientRect();
        const spaceBelow = window.innerHeight - rect.bottom - 12;
        dd.style.top = (rect.bottom + 6) + 'px';
        dd.style.left = Math.max(8, Math.min(rect.left, window.innerWidth - 280)) + 'px';
        dd.style.maxHeight = Math.min(420, Math.max(spaceBelow, 200)) + 'px';
    }

    _toggleDropdown() {
        this._dropdownOpen = !this._dropdownOpen;
        if (this._dropdownOpen) {
            this._buildDropdown();
            this._portalDropdown.classList.add('show');
            this._positionDropdown();
            const searchInput = this._portalDropdown.querySelector('input[type="text"]');
            if (searchInput) requestAnimationFrame(() => searchInput.focus());
        } else if (this._portalDropdown) {
            this._portalDropdown.remove();
            this._portalDropdown = null;
        }
    }

    _onDocClick(e) {
        if (!this._dropdownOpen) return;
        const wrap = this._container.querySelector('.filter-bar-add-wrap');
        const dd = this._portalDropdown;
        if (wrap && !wrap.contains(e.target) && (!dd || !dd.contains(e.target))) {
            this._dropdownOpen = false;
            if (dd) { dd.remove(); this._portalDropdown = null; }
        }
    }

    /* ── add / remove ─────────────────────────────────────────── */

    _addFilter(key) {
        if (this._visibleKeys.includes(key)) return;
        this._visibleKeys.push(key);
        this._saveVisible();
        this._render();
        this._populateAll();
    }

    _removeFilter(key) {
        this._visibleKeys = this._visibleKeys.filter(k => k !== key);
        this._saveVisible();
        this._render();
        this._populateAll();
        if (this._autoApply) this._fireChange();
    }

    /* ── populate ─────────────────────────────────────────────── */

    _populateAll() {
        const data = this._apiData || {};
        for (const f of this._config.filters) {
            if (!this._visibleKeys.includes(f.key)) continue;
            const elId = this._elId(f.key);

            if (f.type === 'daterange' || f.type === 'text') continue;

            if (f.type === 'datalist' && f.populateDatalist) {
                f.populateDatalist(elId + '-list', data);
                continue;
            }

            if (f.static) {
                const sel = document.getElementById(elId);
                if (!sel) continue;
                sel.innerHTML = '<option value="">' + this._esc(f.placeholder || 'All') + '</option>';
                for (const opt of f.static) {
                    const o = document.createElement('option');
                    if (typeof opt === 'object') { o.value = opt.value; o.textContent = opt.label; }
                    else { o.value = opt; o.textContent = opt; }
                    sel.appendChild(o);
                }
                continue;
            }

            if (f.populate && data[f.populate]) {
                const items = f.mapItems ? f.mapItems(data[f.populate]) : data[f.populate];
                populateSelect(elId, items, f.valueKey || null, f.labelKey || null, f.placeholder || 'All');
            }
        }
    }

    /* ── localStorage ─────────────────────────────────────────── */

    _loadVisible() {
        const defaults = [...(this._config.defaults || [])];
        if (!this._storageKey) return defaults;
        try {
            const raw = localStorage.getItem('filterBar:' + this._storageKey);
            if (!raw) return defaults;
            const saved = JSON.parse(raw);
            if (!Array.isArray(saved.visible)) return defaults;
            const merged = [...new Set([...defaults, ...saved.visible])];
            const validKeys = new Set(this._config.filters.map(f => f.key));
            return merged.filter(k => validKeys.has(k));
        } catch (e) { return defaults; }
    }

    _saveVisible() {
        if (!this._storageKey) return;
        try { localStorage.setItem('filterBar:' + this._storageKey, JSON.stringify({ visible: this._visibleKeys })); }
        catch (e) { /* quota or private mode */ }
    }

    _clearStorage() {
        if (!this._storageKey) return;
        try { localStorage.removeItem('filterBar:' + this._storageKey); } catch (e) {}
    }

    /* ── helpers ───────────────────────────────────────────────── */

    _el(key) { return document.getElementById(this._elId(key)); }
    _elId(key) { return this._prefix ? this._prefix + '-' + key : key; }
    _esc(s) {
        if (typeof escapeHtml === 'function') return escapeHtml(s);
        return String(s).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
    }
    _fmtYMD(d) { return d.toISOString().slice(0, 10); }
    _fireChange() {
        if (this._onChange) this._onChange(this.getParams());
        if (this._autoApply) this._onApply(this.getParams());
    }
}

window.FilterBar = FilterBar;
