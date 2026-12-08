/**
 * Trivy Dashboard — Findings Module
 * Lightweight wrapper — the heavy finding logic lives in
 * container-security.js (csLoadFindings) and shared-ui.js (buildFindingCard).
 *
 * This module provides the finding-detail modal and raw-data toggle.
 */

/* ── Finding Detail Modal ─────────────────────────────────────── */

function showFindingDetail(findingId) {
    var modalEl = document.getElementById('finding-detail-modal');
    if (!modalEl) {
        modalEl = document.createElement('div');
        modalEl.id = 'finding-detail-modal';
        modalEl.className = 'modal fade';
        modalEl.setAttribute('tabindex', '-1');
        modalEl.innerHTML = '<div class="modal-dialog modal-lg modal-dialog-scrollable">'
            + '<div class="modal-content">'
            + '<div class="modal-header"><h5 class="modal-title"><i class="fas fa-bug me-2"></i>Finding Detail</h5>'
            + '<button type="button" class="btn-close" data-bs-dismiss="modal"></button></div>'
            + '<div class="modal-body" id="finding-detail-body"></div>'
            + '</div></div>';
        document.body.appendChild(modalEl);
    }

    var body = document.getElementById('finding-detail-body');
    if (body) body.innerHTML = showLoader('Loading...');

    var modal = bootstrap.Modal.getOrCreateInstance(modalEl);
    modal.show();

    api.getFindingRaw(findingId)
        .then(function (data) {
            var html = '';
            html += '<div class="mb-3">';
            html += '<span class="sev-badge ' + severityClass(data.severity) + '">'
                + '<i class="fas ' + severityIcon(data.severity) + '"></i> '
                + escapeHtml(data.severity) + '</span> ';
            html += '<span class="status-pill status-pill-' + (data.status || 'open') + '">'
                + escapeHtml(data.status) + '</span>';
            html += '</div>';

            html += feField('CVE / Check', data.check_external_id || data.cve_id);
            html += feField('Title', data.check_title || data.title);
            html += feField('Resource', data.resource_name || data.resource_id);
            html += feField('Image', data.image_name);
            html += feField('Package', data.package_name);
            html += feField('Installed Version', data.installed_version);
            html += feField('Fixed Version', data.fixed_version);
            html += feField('Team', data.team_name);
            html += feField('Service', data.service_name);
            html += feField('Environment', data.environment);
            html += feField('Discovered', fmtDate(data.discovered_at));
            if (data.resolved_at) html += feField('Resolved', fmtDate(data.resolved_at));

            if (data.epss_score !== undefined) {
                html += feField('EPSS Score', (data.epss_score * 100).toFixed(2) + '%');
            }
            if (data.kev_listed) {
                html += feField('KEV', 'Listed in CISA KEV catalog');
            }

            if (data.description) {
                html += '<hr style="border-color:var(--border);">';
                html += '<div style="font-size:0.82rem;color:var(--text-body);">' + escapeHtml(data.description) + '</div>';
            }

            // Raw JSON
            html += '<div class="mt-3">';
            html += '<button class="btn btn-sm btn-outline-secondary" onclick="document.getElementById(\'fd-raw\').classList.toggle(\'d-none\')">'
                + '<i class="fas fa-code me-1"></i>Raw JSON</button>';
            html += '<pre id="fd-raw" class="d-none mt-2" style="font-size:0.75rem;max-height:400px;overflow:auto;background:var(--surface-inset);padding:12px;border-radius:8px;color:var(--text-body);">'
                + escapeHtml(JSON.stringify(data, null, 2)) + '</pre>';
            html += '</div>';

            body.innerHTML = html;
        })
        .catch(function (err) {
            body.innerHTML = '<div class="text-center text-danger py-4">' + escapeHtml(err.message) + '</div>';
        });
}
