/**
 * Trivy Dashboard — Container Security Module
 * Orchestrates the executive dashboard, findings, suppressions, and history tabs.
 */

var CS_SCANNER = 'trivy';

/* ── State ────────────────────────────────────────────────────── */
var _csExecBar = null;
var _csFindBar = null;
var _csExecChart = null;
var _csExecPage = 1;
var _csFindPage = 1;
var _csSuppPage = 1;
var _csExecDataMap = {};
var _csSuppDataMap = {};
var _csCmpFpA = null;
var _csCmpFpB = null;
var _csCmpChart = null;
var _csHistCtrl = null;
var _csExecLoaded = false;

/* ══════════════════════════════════════════════════════════════════
   EXECUTIVE DASHBOARD
   ══════════════════════════════════════════════════════════════════ */

function csLoadExecDashboard() {
    if (!_csExecBar) {
        _csExecBar = new FilterBar({
            container: '#cs-exec-filters',
            config: FILTER_CONFIGS.CS_EXEC,
            storageKey: 'cs-exec',
            prefix: 'cs-exec',
            onApply: function () { csLoadExecDashboard(); },
            autoApply: false,
        });
        api.getExecFilters()
            .then(function (data) {
                _csExecBar.init(data);
                _csExecLoaded = true;
                _doLoadExecDashboard();
            })
            .catch(function (err) {
                console.error('Failed to load exec filters:', err);
                _csExecBar.init({});
                _doLoadExecDashboard();
            });
        return;
    }
    _doLoadExecDashboard();
}

function _doLoadExecDashboard() {
    var params = csGetExecFilterParams();
    csLoadExecSummary(params);
    csLoadExecFindings(1);
    csLoadTopBuilds(params);
    execTrendRefresh('cs-exec', CS_SCANNER, { params: params });
}

function csGetExecFilterParams() {
    var params = _csExecBar ? _csExecBar.getParams() : {};
    params.scanner_id = CS_SCANNER;
    var groupBy = document.getElementById('cs-exec-group-by');
    if (groupBy && groupBy.value) params.group_by = groupBy.value;
    return params;
}

function csResetExecFilters() {
    if (_csExecBar) _csExecBar.reset();
}

/* ── Executive Summary (KPI) ──────────────────────────────────── */

function csLoadExecSummary(params) {
    params = params || csGetExecFilterParams();
    api.getExecSummary(params)
        .then(function (data) {
            renderExecKpiBadges('cs-exec-kpi-badges', data, { tiContainerId: 'cs-threat-intel-kpi' });
        })
        .catch(function (err) {
            document.getElementById('cs-exec-kpi-badges').innerHTML =
                '<span class="badge bg-danger">' + escapeHtml(err.message) + '</span>';
        });
}

/* ── Top Builds ───────────────────────────────────────────────── */

function csLoadTopBuilds(params) {
    params = params || csGetExecFilterParams();
    api.getExecTopBuilds(params)
        .then(function (data) {
            var rows = data.builds || [];
            var tbody = document.getElementById('cs-top-builds-body');
            if (!tbody) return;
            if (!rows.length) {
                tbody.innerHTML = '<tr><td colspan="9" class="text-center text-muted py-3">No build data</td></tr>';
                return;
            }
            var esc = escapeHtml;
            tbody.innerHTML = rows.map(function (b) {
                return '<tr>'
                    + '<td>' + esc(b.ci_service || b.service_name || '--') + '</td>'
                    + '<td>' + esc(b.ci_build_number || '--') + '</td>'
                    + '<td>' + esc(b.ci_branch || '--') + '</td>'
                    + '<td style="text-align:center;color:var(--critical);">' + (b.critical || 0) + '</td>'
                    + '<td style="text-align:center;color:var(--high);">' + (b.high || 0) + '</td>'
                    + '<td style="text-align:center;color:var(--medium);">' + (b.medium || 0) + '</td>'
                    + '<td style="text-align:center;color:var(--low);">' + (b.low || 0) + '</td>'
                    + '<td style="text-align:center;font-weight:600;">' + (b.total || 0) + '</td>'
                    + '<td>' + fmtDate(b.completed_at || b.started_at) + '</td>'
                    + '</tr>';
            }).join('');
        })
        .catch(function (err) {
            var tbody = document.getElementById('cs-top-builds-body');
            if (tbody) tbody.innerHTML = '<tr><td colspan="9" class="text-center text-danger">' + escapeHtml(err.message) + '</td></tr>';
        });
}

/* ── Executive Findings ───────────────────────────────────────── */

function csLoadExecFindings(page) {
    _csExecPage = page || 1;
    var params = csGetExecFilterParams();
    var perPage = document.getElementById('cs-exec-per-page');
    params.per_page = perPage ? parseInt(perPage.value, 10) : 24;
    params.page = _csExecPage;

    var sortEl = document.getElementById('cs-exec-sort-select');
    if (sortEl && sortEl.value) {
        var parts = sortEl.value.split(':');
        params.sort_by = parts[0];
        params.sort_dir = parts[1] || 'desc';
    }

    var body = document.getElementById('cs-exec-findings-body');
    if (body) body.innerHTML = '<div style="grid-column:1/-1;">' + showLoader('Loading findings...') + '</div>';

    api.getExecFindings(params)
        .then(function (data) {
            _csExecDataMap = {};
            var findings = data.findings || [];
            findings.forEach(function (f) {
                _csExecDataMap[f.id || f.fingerprint] = f;
            });

            renderCompactFindingCards(
                'cs-exec-findings-body',
                'cs-exec-page-info',
                'cs-exec-pagination',
                data,
                'csLoadExecFindings'
            );

            var countEl = document.getElementById('cs-exec-findings-count');
            if (countEl) countEl.textContent = '(' + (data.total || 0) + ')';

            var totalEl = document.getElementById('cs-exec-total');
            if (totalEl) totalEl.textContent = data.total || 0;
        })
        .catch(function (err) {
            if (body) body.innerHTML = '<div style="grid-column:1/-1;" class="text-center text-danger py-4">' + escapeHtml(err.message) + '</div>';
        });
}

function csOnExecSortChange() {
    csLoadExecFindings(1);
}

/* ══════════════════════════════════════════════════════════════════
   FINDINGS SUB-TAB
   ══════════════════════════════════════════════════════════════════ */

function csLoadFindings(page) {
    _csFindPage = page || 1;

    if (!_csFindBar) {
        _csFindBar = new FilterBar({
            container: '#cs-find-filters',
            config: FILTER_CONFIGS.CS_FIND,
            storageKey: 'cs-find',
            prefix: 'cs-find',
            onApply: function () { csLoadFindings(1); },
            autoApply: false,
        });
        api.getFindingsFilters()
            .then(function (data) {
                _csFindBar.init(data);
                _doLoadFindings();
            })
            .catch(function (err) {
                console.error('Failed to load findings filters:', err);
                _csFindBar.init({});
                _doLoadFindings();
            });
        return;
    }
    _doLoadFindings();
}

function _doLoadFindings() {
    var params = _csGetFindingsParams();
    _loadFindingsQuickStats();
    _fetchFindings(params);
}

function _csGetFindingsParams() {
    var params = _csFindBar ? _csFindBar.getParams() : {};
    params.scanner_id = CS_SCANNER;
    params.page = _csFindPage;
    var perPage = document.getElementById('cs-find-per-page');
    params.per_page = perPage ? parseInt(perPage.value, 10) : 24;
    var sortEl = document.getElementById('cs-find-sort');
    if (sortEl && sortEl.value) {
        var parts = sortEl.value.split(':');
        params.sort_by = parts[0];
        params.sort_dir = parts[1] || 'desc';
    }
    return params;
}

function _loadFindingsQuickStats() {
    api.getFindingsSummary()
        .then(function (data) {
            _setVal('cs-find-total-open', data.open || 0);
            _setVal('cs-find-critical', data.by_severity ? data.by_severity.Critical : 0);
            _setVal('cs-find-high', data.by_severity ? data.by_severity.High : 0);
            _setVal('cs-find-medium', data.by_severity ? data.by_severity.Medium : 0);
            _setVal('cs-find-low', data.by_severity ? data.by_severity.Low : 0);
            var countEl = document.getElementById('cs-find-count');
            if (countEl) countEl.textContent = data.total || 0;
        })
        .catch(function () {});
}

function _fetchFindings(params) {
    var body = document.getElementById('cs-find-body');
    if (body) body.innerHTML = showLoader('Loading findings...');

    api.getExecFindings(params)
        .then(function (data) {
            var findings = data.findings || [];
            if (!findings.length) {
                body.innerHTML = '<div class="text-center text-muted py-4">No findings match the current filters</div>';
            } else {
                body.innerHTML = findings.map(function (f) {
                    return buildFindingCard(f, { showActions: true });
                }).join('');
            }

            var pageInfo = document.getElementById('cs-find-page-info');
            if (pageInfo) pageInfo.textContent = 'Page ' + (data.page || 1) + ' of ' + (data.pages || 1);
            renderPagination('cs-find-pagination', data.page || 1, data.pages || 1, 'csLoadFindings');

            var countEl = document.getElementById('cs-find-count');
            if (countEl) countEl.textContent = data.total || 0;
        })
        .catch(function (err) {
            if (body) body.innerHTML = '<div class="text-center text-danger py-4">' + escapeHtml(err.message) + '</div>';
        });
}

/* ══════════════════════════════════════════════════════════════════
   SUPPRESSIONS SUB-TAB
   ══════════════════════════════════════════════════════════════════ */

function csLoadSuppressions(page) {
    _csSuppPage = page || 1;
    var body = document.getElementById('cs-supp-body');
    if (body) body.innerHTML = showLoader('Loading suppressions...');

    api.getExecFindings({
        scanner_id: CS_SCANNER,
        status: 'suppressed',
        page: _csSuppPage,
        per_page: 25,
    })
        .then(function (data) {
            var findings = data.findings || [];
            _csSuppDataMap = {};
            findings.forEach(function (f) { _csSuppDataMap[f.id || f.fingerprint] = f; });

            if (!findings.length) {
                body.innerHTML = '<div class="text-center text-muted py-4">No suppressed findings</div>';
            } else {
                body.innerHTML = findings.map(function (f) {
                    return buildFindingCard(f, { showActions: true });
                }).join('');
            }

            var paginationEl = document.getElementById('cs-supp-pagination');
            if (paginationEl) {
                var total = data.total || 0;
                var pages = data.pages || 1;
                paginationEl.innerHTML = total > 0
                    ? '<span class="text-muted">Page ' + _csSuppPage + ' of ' + pages + ' (' + total + ' suppressed)</span>'
                    : '';
                if (pages > 1) {
                    var nav = '';
                    if (_csSuppPage > 1) nav += '<button class="btn btn-sm btn-outline-secondary" onclick="csLoadSuppressions(' + (_csSuppPage - 1) + ')">Prev</button> ';
                    if (_csSuppPage < pages) nav += '<button class="btn btn-sm btn-outline-secondary" onclick="csLoadSuppressions(' + (_csSuppPage + 1) + ')">Next</button>';
                    paginationEl.innerHTML += ' ' + nav;
                }
            }
        })
        .catch(function (err) {
            if (body) body.innerHTML = '<div class="text-center text-danger py-4">' + escapeHtml(err.message) + '</div>';
        });
}

function csRefreshSuppressions() {
    csLoadSuppressions(_csSuppPage);
}

/* ══════════════════════════════════════════════════════════════════
   HISTORY SUB-TAB
   ══════════════════════════════════════════════════════════════════ */

function csLoadHistory(page) {
    if (!_csHistCtrl) {
        _csHistCtrl = initHistoryTab({
            prefix: 'csHist',
            scannerId: CS_SCANNER,
            bodyId: 'cs-history-body',
        });
        window._csHistCtrl = _csHistCtrl;
    }
    _csHistCtrl.loadPage(page || 1);
}

/* ══════════════════════════════════════════════════════════════════
   PERIOD COMPARISON
   ══════════════════════════════════════════════════════════════════ */

function csRunPeriodCompare() {
    var noData = document.getElementById('cs-cmp-no-data');
    var bodyEl = document.getElementById('cs-cmp-body');
    if (!noData || !bodyEl) return;

    var fpA = _csCmpFpA;
    var fpB = _csCmpFpB;

    if ((!fpA || !fpA.selectedDates || fpA.selectedDates.length < 2) ||
        (!fpB || !fpB.selectedDates || fpB.selectedDates.length < 2)) {
        noData.style.display = '';
        bodyEl.style.display = 'none';
        return;
    }

    noData.style.display = 'none';
    bodyEl.style.display = '';

    var params = {
        scanner_id: CS_SCANNER,
        from_a: fpA.selectedDates[0].toISOString().slice(0, 10),
        to_a:   fpA.selectedDates[1].toISOString().slice(0, 10),
        from_b: fpB.selectedDates[0].toISOString().slice(0, 10),
        to_b:   fpB.selectedDates[1].toISOString().slice(0, 10),
    };

    var svc = document.getElementById('cs-cmp-service');
    if (svc && svc.value) params.service_id = svc.value;
    var env = document.getElementById('cs-cmp-env');
    if (env && env.value) params.environment = env.value;
    var branch = document.getElementById('cs-cmp-branch');
    if (branch && branch.value) params.ci_branch = branch.value;

    api.get('/api/dashboard/exec-summary', params)
        .then(function (data) {
            var kpiRow = document.getElementById('cs-cmp-kpi-row');
            if (kpiRow && data.comparison) {
                var c = data.comparison;
                kpiRow.innerHTML = _cmpKpi('Total', c.a_total, c.b_total)
                    + _cmpKpi('Open', c.a_open, c.b_open)
                    + _cmpKpi('Critical', c.a_critical, c.b_critical);
            }
            if (data.comparison && data.comparison.chart) {
                _csCmpChart = unregisterFactoryChart(_csCmpChart);
                _csCmpChart = createSquadResourceChart(
                    document.getElementById('cs-cmp-chart'),
                    data.comparison.chart
                );
            }
        })
        .catch(function (err) {
            noData.style.display = '';
            noData.innerHTML = '<span class="text-danger">' + escapeHtml(err.message) + '</span>';
            bodyEl.style.display = 'none';
        });
}

function _cmpKpi(label, a, b) {
    var diff = (b || 0) - (a || 0);
    var arrow = diff > 0 ? '↑' : diff < 0 ? '↓' : '→';
    var cls = diff > 0 ? 'text-danger' : diff < 0 ? 'text-success' : 'text-muted';
    return '<div style="padding:8px 14px;background:var(--surface);border:1px solid var(--border);border-radius:8px;text-align:center;min-width:100px;">'
        + '<div style="font-size:0.72rem;color:var(--text-secondary);text-transform:uppercase;">' + escapeHtml(label) + '</div>'
        + '<div style="font-size:1.1rem;font-weight:700;color:var(--text-heading);">' + (a || 0) + ' → ' + (b || 0) + '</div>'
        + '<div class="' + cls + '" style="font-size:0.8rem;">' + arrow + ' ' + Math.abs(diff) + '</div>'
        + '</div>';
}

/* ── Init comparison date pickers ─────────────────────────────── */

document.addEventListener('DOMContentLoaded', function () {
    var dateA = document.getElementById('cs-cmp-date-a');
    var dateB = document.getElementById('cs-cmp-date-b');
    if (dateA && typeof flatpickr !== 'undefined') {
        _csCmpFpA = flatpickr(dateA, { mode: 'range', dateFormat: 'Y-m-d' });
    }
    if (dateB && typeof flatpickr !== 'undefined') {
        _csCmpFpB = flatpickr(dateB, { mode: 'range', dateFormat: 'Y-m-d' });
    }

    // Populate comparison dropdowns from exec filters
    api.getExecFilters()
        .then(function (data) {
            populateSelect('cs-cmp-service', (data.services || []).map(function (s) {
                return { value: s.slug || s.id, label: s.name || s.slug };
            }), 'value', 'label', 'All Services');
            populateSelect('cs-cmp-env', data.environments || [], null, null, 'All Environments');
            populateSelect('cs-cmp-branch', (data.ci_branches || []).map(function (b) {
                return typeof b === 'string' ? b : b.name;
            }), null, null, 'All Branches');
        })
        .catch(function () {});
});

