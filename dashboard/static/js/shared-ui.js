/**
 * Trivy Dashboard — Shared UI Utilities
 * Common functions used across the dashboard.
 */

/* ── Basic Helpers ────────────────────────────────────────────── */

function cssVar(name) {
    return getComputedStyle(document.documentElement).getPropertyValue(name).trim();
}

function debounce(fn, ms) {
    var timer;
    return function () {
        var ctx = this, args = arguments;
        clearTimeout(timer);
        timer = setTimeout(function () { fn.apply(ctx, args); }, ms || 300);
    };
}

function escapeHtml(text) {
    if (!text) return '';
    var div = document.createElement('div');
    div.textContent = String(text);
    return div.innerHTML;
}

function _isDark() {
    return document.documentElement.getAttribute('data-theme') === 'dark';
}

/* ── CSS Spinner Loader () ─────────────────────── */

function showLoader(msg, size) {
    size = size || 'md';
    var spinnerSize = size === 'sm' ? '24px' : size === 'lg' ? '48px' : '36px';
    return '<div class="loader-wrap">'
        + '<div class="loader-spinner" style="width:' + spinnerSize + ';height:' + spinnerSize + '"></div>'
        + (msg ? '<div class="loader-msg">' + escapeHtml(msg) + '</div>' : '')
        + '</div>';
}

/* ── Date Formatting ──────────────────────────────────────────── */

function fmtDate(isoString) {
    if (!isoString) return '';
    try {
        var d = new Date(isoString);
        if (isNaN(d.getTime())) return isoString;
        return d.toLocaleString('en-GB', {
            day: '2-digit', month: 'short', year: 'numeric',
            hour: '2-digit', minute: '2-digit',
        });
    } catch (e) {
        return isoString;
    }
}

/* ── Severity Helpers ─────────────────────────────────────────── */

function severityClass(sev) {
    if (!sev) return '';
    var s = sev.charAt(0).toUpperCase() + sev.slice(1).toLowerCase();
    return 'sev-badge-' + s;
}

function severityIcon(sev) {
    var icons = {
        Critical: 'fa-skull-crossbones',
        High:     'fa-exclamation-triangle',
        Medium:   'fa-exclamation-circle',
        Low:      'fa-info-circle',
        Info:     'fa-info',
    };
    return icons[sev] || 'fa-question-circle';
}

/* ── Select Population ────────────────────────────────────────── */

function populateSelect(selectId, items, valueKey, labelKey, placeholder) {
    var el = document.getElementById(selectId);
    if (!el) return;
    var current = el.value;
    el.innerHTML = '';
    if (placeholder) {
        var opt = document.createElement('option');
        opt.value = '';
        opt.textContent = placeholder;
        el.appendChild(opt);
    }
    (items || []).forEach(function (item) {
        var opt = document.createElement('option');
        opt.value = typeof item === 'string' ? item : (item[valueKey] || '');
        opt.textContent = typeof item === 'string' ? item : (item[labelKey] || item[valueKey] || '');
        el.appendChild(opt);
    });
    if (current) el.value = current;
}

/* ── Preset Button Helper ─────────────────────────────────────── */

function _setActivePreset(selector, days) {
    document.querySelectorAll(selector + ' [data-days]').forEach(function (btn) {
        btn.classList.toggle('active', btn.getAttribute('data-days') === String(days));
    });
}

/* ── Pagination ───────────────────────────────────────────────── */

function renderPagination(containerId, page, pages, loadFnName) {
    var el = document.getElementById(containerId);
    if (!el) return;
    if (pages <= 1) { el.innerHTML = ''; return; }

    var html = '';
    if (page > 1) {
        html += '<li class="page-item"><a class="page-link" href="#" onclick="' + loadFnName + '(' + (page - 1) + '); return false;">&laquo;</a></li>';
    }
    var start = Math.max(1, page - 2);
    var end = Math.min(pages, page + 2);
    for (var i = start; i <= end; i++) {
        html += '<li class="page-item' + (i === page ? ' active' : '') + '">'
            + '<a class="page-link" href="#" onclick="' + loadFnName + '(' + i + '); return false;">' + i + '</a></li>';
    }
    if (page < pages) {
        html += '<li class="page-item"><a class="page-link" href="#" onclick="' + loadFnName + '(' + (page + 1) + '); return false;">&raquo;</a></li>';
    }
    el.innerHTML = html;
}

/* ── KPI Badge Rendering ──────────────────────────────────────── */

function renderExecKpiBadges(containerId, kpi, opts) {
    opts = opts || {};
    var el = document.getElementById(containerId);
    if (!el) return;

    var badges = [
        { label: 'Total',      val: kpi.total      || 0, icon: 'fa-shield-alt',  cls: '' },
        { label: 'Open',       val: kpi.open       || 0, icon: 'fa-exclamation-circle', cls: 'text-danger' },
        { label: 'Resolved',   val: kpi.resolved   || 0, icon: 'fa-check-circle', cls: 'text-success' },
        { label: 'Suppressed', val: kpi.suppressed || 0, icon: 'fa-ban',          cls: 'text-warning' },
    ];

    if (kpi.unique_resources !== undefined) {
        badges.push({ label: 'Resources', val: kpi.unique_resources, icon: 'fa-server', cls: '' });
    }
    if (kpi.unique_checks !== undefined) {
        badges.push({ label: 'Checks', val: kpi.unique_checks, icon: 'fa-clipboard-check', cls: '' });
    }

    el.innerHTML = badges.map(function (b) {
        return '<span class="kpi-badge">'
            + '<i class="fas ' + b.icon + ' ' + b.cls + '"></i> '
            + '<span class="kpi-badge-val">' + (b.val || 0).toLocaleString() + '</span> '
            + '<span class="kpi-badge-label">' + b.label + '</span>'
            + '</span>';
    }).join('');

    // Threat intelligence KPIs
    var tiWrap = document.getElementById(opts.tiContainerId || 'cs-threat-intel-kpi');
    if (tiWrap && (kpi.kev_count !== undefined || kpi.epss_high_count !== undefined)) {
        tiWrap.classList.remove('d-none');
        _setVal('cs-ti-kev-val', kpi.kev_count);
        _setVal('cs-ti-epss-high-val', kpi.epss_high_count);
        _setVal('cs-ti-ransomware-val', kpi.ransomware_count || 0);
        _setVal('cs-ti-avg-epss-val', kpi.avg_epss !== undefined ? kpi.avg_epss.toFixed(3) : '—');
    }
}

function _setVal(id, val) {
    var el = document.getElementById(id);
    if (el) el.textContent = val !== undefined && val !== null ? val : '—';
}

/* ── Exec Trend Refresh ───────────────────────────────────────── */

function execTrendRefresh(prefix, scannerId, opts) {
    opts = opts || {};
    var params = Object.assign({ scanner_id: scannerId }, opts.params || {});
    api.get('/api/dashboard/exec-summary', params, { abortKey: prefix + '-trend' })
        .then(function (data) {
            if (!data.trend) return;
            var trendKpi = document.getElementById(prefix + '-trend-kpi');
            if (trendKpi && data.trend.summary) {
                var s = data.trend.summary;
                trendKpi.innerHTML = [
                    _trendKpi('Open', s.open || 0, DATASET_COLORS.open.border),
                    _trendKpi('Resolved', s.resolved || 0, DATASET_COLORS.resolved.border),
                    _trendKpi('Suppressed', s.suppressed || 0, DATASET_COLORS.suppressed.border),
                ].join('');
            }
            var canvasId = prefix + '-trend-chart';
            if (window._execTrendChart) window._execTrendChart = unregisterFactoryChart(window._execTrendChart);
            if (data.trend.groups) {
                window._execTrendChart = renderExecChart(null, canvasId, data.trend.groups, {
                    yTitle: 'Findings',
                });
            }
        })
        .catch(function (err) {
            console.error('Trend refresh error:', err);
        });
}

function _trendKpi(label, val, color) {
    return '<span class="trend-kpi-item">'
        + '<span class="trend-kpi-dot" style="background:' + color + '"></span>'
        + '<strong>' + val + '</strong> ' + label
        + '</span>';
}

/* ── Compact Finding Cards ────────────────────────────────────── */

function renderCompactFindingCards(bodyId, pageInfoId, paginationId, data, loadFnName) {
    var body = document.getElementById(bodyId);
    if (!body) return;

    var findings = data.findings || [];
    var total = data.total || 0;
    var page = data.page || 1;
    var pages = data.pages || 1;

    if (!findings.length) {
        body.innerHTML = '<div style="grid-column:1/-1;" class="text-center text-muted py-4">No findings match the current filters</div>';
    } else {
        body.innerHTML = findings.map(function (f) {
            return buildFindingCard(f, { compact: true });
        }).join('');
    }

    var pageInfo = document.getElementById(pageInfoId);
    if (pageInfo) pageInfo.textContent = 'Page ' + page + ' of ' + pages + ' (' + total + ' findings)';

    renderPagination(paginationId, page, pages, loadFnName);
}

/* ── Finding Card Builder ─────────────────────────────────────── */

function buildFindingCard(f, config) {
    config = config || {};
    var esc = escapeHtml;
    var sev = f.severity || 'Medium';
    var status = f.status || 'open';
    var title = f.check_external_id || f.cve_id || f.check_title || 'Finding';
    var subtitle = f.check_title || f.package_name || '';
    var cardId = 'fc-' + (f.id || f.fingerprint || Math.random().toString(36).slice(2));

    var contextTags = '';
    if (f.kev_listed) {
        contextTags += '<span class="ctx-tag ctx-tag-kev"><i class="fas fa-exclamation-triangle"></i> KEV</span> ';
    }
    if (f.epss_score && f.epss_score >= 0.1) {
        contextTags += '<span class="ctx-tag ctx-tag-epss"><i class="fas fa-crosshairs"></i> EPSS ' + (f.epss_score * 100).toFixed(1) + '%</span> ';
    }

    var html = '<div class="finding-card" id="' + cardId + '">'
        + '<div class="finding-card-header" onclick="toggleFindingCard(\'' + cardId + '\')">'
        + '<span class="sev-badge ' + severityClass(sev) + '"><i class="fas ' + severityIcon(sev) + '"></i> ' + esc(sev) + '</span>'
        + '<div style="flex:1;min-width:0;">'
        + '<div style="font-weight:600;font-size:0.85rem;color:var(--text-heading);">' + esc(title) + '</div>'
        + (subtitle ? '<div style="font-size:0.78rem;color:var(--text-secondary);margin-top:1px;">' + esc(subtitle) + '</div>' : '')
        + (contextTags ? '<div style="margin-top:4px;">' + contextTags + '</div>' : '')
        + '</div>'
        + '<span class="status-pill status-pill-' + status + '">' + esc(status) + '</span>'
        + '</div>';

    // Build expandable body
    html += '<div class="finding-card-body" id="' + cardId + '-body">';
    html += buildFindingBody(f, config);
    html += '</div></div>';

    return html;
}

function buildFindingBody(f, config) {
    config = config || {};
    var esc = escapeHtml;
    var html = '';

    html += feField('Resource', f.resource_name || f.resource_id);

    if (f.image_name) html += feField('Image', f.image_name);
    if (f.package_name) html += feField('Package', f.package_name + (f.installed_version ? ' ' + f.installed_version : ''));
    if (f.fixed_version) html += feField('Fixed Version', f.fixed_version);
    if (f.team_name) html += feField('Team', f.team_name);
    if (f.service_name) html += feField('Service', f.service_name);
    if (f.environment) html += feField('Environment', f.environment);

    html += feField('Discovered', fmtDate(f.discovered_at));
    if (f.resolved_at) html += feField('Resolved', fmtDate(f.resolved_at));

    if (f.description) {
        html += '<div class="fe-section-header" onclick="this.nextElementSibling.classList.toggle(\'show\')">'
            + '<i class="fas fa-chevron-right"></i> Description</div>'
            + '<div class="fe-section-body" style="display:none;font-size:0.82rem;color:var(--text-body);">'
            + esc(f.description) + '</div>';
    }

    // Action buttons
    if (!config.compact || config.showActions) {
        html += '<div class="action-btn-group mt-2">';
        if (f.status === 'open') {
            html += '<button class="btn btn-xs btn-outline-warning" onclick="event.stopPropagation(); api.suppressFinding(\'' + f.id + '\').then(function(){ location.reload(); })"><i class="fas fa-ban me-1"></i>Suppress</button>';
            html += '<button class="btn btn-xs btn-outline-success" onclick="event.stopPropagation(); api.resolveFinding(\'' + f.id + '\').then(function(){ location.reload(); })"><i class="fas fa-check me-1"></i>Resolve</button>';
        }
        if (f.status === 'suppressed' || f.status === 'resolved') {
            html += '<button class="btn btn-xs btn-outline-secondary" onclick="event.stopPropagation(); api.reopenFinding(\'' + f.id + '\').then(function(){ location.reload(); })"><i class="fas fa-undo me-1"></i>Reopen</button>';
        }
        if (f.fingerprint) {
            html += '<button class="btn btn-xs btn-outline-info" onclick="event.stopPropagation(); showExecTimeline(\'' + f.fingerprint + '\')"><i class="fas fa-stream me-1"></i>Timeline</button>';
        }
        html += '</div>';
    }

    return html;
}

function feField(label, value, opts) {
    opts = opts || {};
    if (!value && value !== 0) return '';
    return '<div class="fe-field">'
        + '<div class="fe-field-label">' + escapeHtml(label) + '</div>'
        + '<div class="fe-field-value' + (opts.mono ? ' fe-mono' : '') + '">'
        + escapeHtml(String(value))
        + (opts.copyable ? ' <button class="fe-copy-btn" onclick="navigator.clipboard.writeText(\'' + escapeHtml(String(value)).replace(/'/g, "\\'") + '\')"><i class="fas fa-copy"></i></button>' : '')
        + '</div></div>';
}

/* ── Toggle Finding Card ──────────────────────────────────────── */

function toggleFindingCard(cardId) {
    var body = document.getElementById(cardId + '-body');
    if (body) body.classList.toggle('show');
}

/* ── Show Exec Timeline Modal ─────────────────────────────────── */

function showExecTimeline(fingerprint) {
    var modalEl = document.getElementById('exec-timeline-modal');
    if (!modalEl) {
        // Create modal dynamically
        modalEl = document.createElement('div');
        modalEl.id = 'exec-timeline-modal';
        modalEl.className = 'modal fade';
        modalEl.setAttribute('tabindex', '-1');
        modalEl.innerHTML = '<div class="modal-dialog modal-lg modal-dialog-scrollable">'
            + '<div class="modal-content">'
            + '<div class="modal-header"><h5 class="modal-title"><i class="fas fa-stream me-2"></i>Finding Timeline</h5>'
            + '<button type="button" class="btn-close" data-bs-dismiss="modal"></button></div>'
            + '<div class="modal-body" id="exec-timeline-body"></div>'
            + '</div></div>';
        document.body.appendChild(modalEl);
    }

    var body = document.getElementById('exec-timeline-body');
    if (body) body.innerHTML = showLoader('Loading timeline...');

    var modal = bootstrap.Modal.getOrCreateInstance(modalEl);
    modal.show();

    api.getExecTimeline(fingerprint)
        .then(function (data) {
            var events = data.events || [];
            var auditEvents = data.audit_events || [];
            if (!events.length && !auditEvents.length) {
                body.innerHTML = '<div class="text-center text-muted py-4">No timeline data available.</div>';
                return;
            }

            var first = events[0] || {};
            var esc = escapeHtml;
            var timeline = [];
            events.forEach(function (ev) {
                timeline.push(Object.assign({}, ev, { _type: 'finding', _sort: ev.discovered_at || '' }));
            });
            auditEvents.forEach(function (a) {
                timeline.push(Object.assign({}, a, { _type: 'audit', _sort: a.created_at || '' }));
            });
            timeline.sort(function (a, b) { return (b._sort || '').localeCompare(a._sort || ''); });

            body.innerHTML = '<div class="tl-header-card">'
                + '<div class="tl-header-row">'
                + '<div class="tl-header-field"><div class="tl-header-label">Resource</div><div class="tl-header-value">' + esc(first.resource_name || first.resource_id || '--') + '</div></div>'
                + '<div class="tl-header-field"><div class="tl-header-label">CVE</div><div class="tl-header-value" style="color:var(--sky-600);font-weight:600;">' + esc(first.check_external_id || '--') + '</div></div>'
                + '</div>'
                + '<div class="tl-header-row">'
                + '<div class="tl-header-field"><div class="tl-header-label">Team / Service</div><div class="tl-header-value">' + esc(first.team_name || 'Unassigned') + (first.service_name ? ' → ' + esc(first.service_name) : '') + '</div></div>'
                + '<div class="tl-header-field"><div class="tl-header-label">Fingerprint</div><div class="tl-header-value fe-mono" style="font-size:11px;">' + fingerprint.substring(0, 20) + '...</div></div>'
                + '</div></div>'
                + '<div class="tl-event-count"><i class="fas fa-stream me-1"></i><strong>' + timeline.length + '</strong> events — ' + events.length + ' scans, ' + auditEvents.length + ' actions</div>'
                + '<div class="exec-timeline">' + timeline.map(function (ev) {
                    var color = ev.status === 'open' ? (cssVar('--critical') || '#ef4444')
                        : ev.status === 'resolved' ? (cssVar('--success') || '#10b981')
                        : ev.status === 'suppressed' ? (cssVar('--warning') || '#f59e0b')
                        : (cssVar('--text-muted') || '#94a3b8');
                    return '<div class="tl-event"><div class="tl-event-date">' + fmtDate(ev._sort) + '</div>'
                        + '<div class="tl-event-title">'
                        + '<span style="color:' + color + ';">' + esc(ev._type === 'audit' ? (ev.action || 'Action') : (ev.status || 'scan')) + '</span>'
                        + (ev.performed_by ? ' by ' + esc(ev.performed_by) : '')
                        + (ev.note ? ' — <span style="font-weight:400;color:var(--text-secondary);">' + esc(ev.note) + '</span>' : '')
                        + '</div></div>';
                }).join('') + '</div>';
        })
        .catch(function (err) {
            body.innerHTML = '<div class="text-center text-danger py-4">' + escapeHtml(err.message) + '</div>';
        });
}

/* ── History Tab Initializer ──────────────────────────────────── */

function initHistoryTab(cfg) {
    cfg = cfg || {};
    var prefix = cfg.prefix || 'csHist';
    var scannerId = cfg.scannerId || 'trivy';

    var dateInput = document.getElementById(prefix + '-daterange');
    var fp = null;
    if (dateInput && typeof flatpickr !== 'undefined') {
        fp = flatpickr(dateInput, {
            mode: 'range',
            dateFormat: 'Y-m-d',
            onChange: function () { loadPage(1); },
        });
    }

    // Period presets
    var presetsEl = document.getElementById(prefix + '-period-presets');
    if (presetsEl) {
        presetsEl.querySelectorAll('[data-days]').forEach(function (btn) {
            btn.addEventListener('click', function () {
                var days = btn.getAttribute('data-days');
                presetsEl.querySelectorAll('[data-days]').forEach(function (b) { b.classList.remove('active'); });
                btn.classList.add('active');
                if (fp) {
                    if (days) {
                        var end = new Date();
                        var start = new Date();
                        start.setDate(start.getDate() - parseInt(days, 10));
                        fp.setDate([start, end]);
                    } else {
                        fp.clear();
                    }
                }
                loadPage(1);
            });
        });
    }

    function loadPage(page) {
        var params = {
            scanner_id: scannerId,
            page: page,
            per_page: 25,
        };
        var check = document.getElementById(prefix + '-check');
        if (check && check.value) params.check = check.value;
        var cat = document.getElementById(prefix + '-category');
        if (cat && cat.value) params.category = cat.value;
        var owner = document.getElementById(prefix + '-owner');
        if (owner && owner.value) params.owner = owner.value;
        if (fp && fp.selectedDates && fp.selectedDates.length === 2) {
            params.date_from = fp.selectedDates[0].toISOString().slice(0, 10);
            params.date_to = fp.selectedDates[1].toISOString().slice(0, 10);
        }

        var tbody = document.getElementById(cfg.bodyId || 'cs-history-body');
        if (tbody) tbody.innerHTML = '<tr><td colspan="12" class="text-center text-muted py-4">' + showLoader('Loading...', 'sm') + '</td></tr>';

        api.get('/api/v1/trivy/status', params)
            .then(function (data) {
                var rows = data.executions || [];
                if (!rows.length) {
                    tbody.innerHTML = '<tr><td colspan="12" class="text-center text-muted py-4">No scan history found</td></tr>';
                    return;
                }
                var esc = escapeHtml;
                tbody.innerHTML = rows.map(function (r) {
                    var statusCls = r.status === 'completed' ? 'text-success' : r.status === 'failed' ? 'text-danger' : 'text-warning';
                    return '<tr>'
                        + '<td><span class="' + statusCls + '">' + esc(r.status || '--') + '</span></td>'
                        + '<td>' + esc(r.ci_service || '--') + '</td>'
                        + '<td>' + esc(r.ci_build_number || '--') + '</td>'
                        + '<td style="max-width:200px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;">' + esc(r.ci_image || '--') + '</td>'
                        + '<td>' + esc(r.ci_branch || '--') + '</td>'
                        + '<td style="font-size:11px;" class="fe-mono">' + esc((r.ci_commit || '').substring(0, 8)) + '</td>'
                        + '<td>' + esc(r.ci_author || '--') + '</td>'
                        + '<td>' + esc(r.triggered_by || '--') + '</td>'
                        + '<td style="text-align:center;">' + (r.findings_count || 0) + '</td>'
                        + '<td style="text-align:center;">' + (r.total_cves || 0) + '</td>'
                        + '<td>' + (r.duration_seconds ? r.duration_seconds + 's' : '--') + '</td>'
                        + '<td>' + fmtDate(r.completed_at || r.started_at) + '</td>'
                        + '</tr>';
                }).join('');

                renderPagination(prefix + '-pagination', data.page || 1, data.pages || 1, '_historyTabLoad_' + prefix);
            })
            .catch(function (err) {
                tbody.innerHTML = '<tr><td colspan="12" class="text-center text-danger py-4">' + escapeHtml(err.message) + '</td></tr>';
            });
    }

    var ctrl = { loadPage: loadPage, resetFilters: function () {
        [prefix + '-check', prefix + '-category', prefix + '-owner'].forEach(function (id) {
            var el = document.getElementById(id);
            if (el) el.value = '';
        });
        if (fp) fp.clear();
        if (presetsEl) {
            presetsEl.querySelectorAll('[data-days]').forEach(function (b) {
                b.classList.toggle('active', b.getAttribute('data-days') === '7');
            });
        }
        loadPage(1);
    }};

    window['_historyTabLoad_' + prefix] = loadPage;
    window['_' + prefix + 'Ctrl'] = ctrl;
    return ctrl;
}

/* ── Export Findings (CSV download) ───────────────────────────── */

var EXPORT_COLUMNS = {
    cloud: [
        { key: 'check_external_id', label: 'CVE ID' },
        { key: 'severity', label: 'Severity' },
        { key: 'status', label: 'Status' },
        { key: 'resource_name', label: 'Resource' },
        { key: 'package_name', label: 'Package' },
        { key: 'installed_version', label: 'Version' },
        { key: 'fixed_version', label: 'Fix' },
        { key: 'team_name', label: 'Team' },
        { key: 'service_name', label: 'Service' },
        { key: 'epss_score', label: 'EPSS' },
        { key: 'kev_listed', label: 'KEV' },
        { key: 'discovered_at', label: 'Discovered' },
    ],
};

function exportFindings(opts) {
    opts = opts || {};
    var params = typeof opts.params === 'function' ? opts.params() : (opts.params || {});
    params.per_page = 10000;
    params.page = 1;

    api.get('/api' + (opts.endpoint || '/findings'), params)
        .then(function (data) {
            var rows = data.findings || [];
            var cols = opts.columns || EXPORT_COLUMNS.cloud;
            var csv = cols.map(function (c) { return c.label; }).join(',') + '\n';
            rows.forEach(function (r) {
                csv += cols.map(function (c) {
                    var v = r[c.key];
                    if (v === null || v === undefined) v = '';
                    return '"' + String(v).replace(/"/g, '""') + '"';
                }).join(',') + '\n';
            });

            var blob = new Blob([csv], { type: 'text/csv;charset=utf-8;' });
            var link = document.createElement('a');
            link.href = URL.createObjectURL(blob);
            link.download = (opts.filename || 'findings') + '.csv';
            link.click();
            URL.revokeObjectURL(link.href);
        })
        .catch(function (err) {
            alert('Export failed: ' + err.message);
        });
}

function downloadFilteredSummary(paramsFn) {
    exportFindings({ params: typeof paramsFn === 'function' ? paramsFn() : {}, filename: 'vulnerability-summary' });
}
