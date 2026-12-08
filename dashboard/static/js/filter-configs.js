/**
 * Trivy Dashboard — Filter Configurations
 * Declarative filter definitions for FilterBar instances.
 */

/* ── Shared static option sets ────────────────────────────────── */

var _SEVERITY_STATIC = [
    { value: 'Critical', label: 'Critical' },
    { value: 'High',     label: 'High' },
    { value: 'Medium',   label: 'Medium' },
    { value: 'Low',      label: 'Low' },
];

var _STATUS_STATIC = [
    { value: 'open',       label: 'Open' },
    { value: 'resolved',   label: 'Resolved' },
    { value: 'suppressed', label: 'Suppressed' },
    { value: 'all',        label: 'All Statuses' },
];

var _EPSS_STATIC = [
    { value: '0.9',  label: '≥ 90%' },
    { value: '0.7',  label: '≥ 70%' },
    { value: '0.5',  label: '≥ 50%' },
    { value: '0.3',  label: '≥ 30%' },
    { value: '0.1',  label: '≥ 10%' },
];

var _KEV_STATIC = [
    { value: 'true',  label: 'KEV Listed' },
    { value: 'false', label: 'Not KEV' },
];

/* ── Helper: map team/service objects to select items ──────────── */

function _ownerMapper(items) {
    return (items || []).map(function (o) {
        return { value: o.id || o.slug, label: o.display_name || o.name || o.slug };
    });
}

function _dlPopulate(listId, data, field) {
    var dl = document.getElementById(listId);
    if (!dl) return;
    dl.innerHTML = '';
    var items = data[field] || [];
    items.forEach(function (item) {
        var opt = document.createElement('option');
        opt.value = typeof item === 'string' ? item : (item.name || item.label || item.slug || '');
        dl.appendChild(opt);
    });
}

/* ══════════════════════════════════════════════════════════════════
   CS_EXEC — Executive Dashboard filters
   ══════════════════════════════════════════════════════════════════ */

var CS_EXEC_CONFIG = {
    scannerId: 'trivy',
    defaults: ['status', 'severity', 'team_id', 'daterange'],
    filters: [
        { key: 'status',     label: 'Status',      param: 'status',     type: 'select', static: _STATUS_STATIC,   placeholder: 'Open', group: 'compliance' },
        { key: 'severity',   label: 'Severity',     param: 'severity',   type: 'select', static: _SEVERITY_STATIC, placeholder: 'All', group: 'compliance' },
        { key: 'team_id',    label: 'Team',          param: 'team_id',    type: 'select', populate: 'teams', mapItems: _ownerMapper, valueKey: 'value', labelKey: 'label', placeholder: 'All Teams', group: 'ownership' },
        { key: 'service_id', label: 'Service',       param: 'service_id', type: 'select', populate: 'services', mapItems: _ownerMapper, valueKey: 'value', labelKey: 'label', placeholder: 'All Services', group: 'ownership' },
        { key: 'owner_id',   label: 'Owner',         param: 'owner_id',   type: 'select', populate: 'owners', mapItems: _ownerMapper, valueKey: 'value', labelKey: 'label', placeholder: 'All Owners', group: 'ownership' },
        { key: 'environment', label: 'Environment',  param: 'environment', type: 'select', populate: 'environments', placeholder: 'All', group: 'infra' },
        { key: 'daterange',  label: 'Date Range',    param: 'daterange', type: 'daterange', group: 'time' },
        { key: 'epss_min',   label: 'EPSS ≥',        param: 'epss_min', type: 'select', static: _EPSS_STATIC, placeholder: 'Any EPSS', group: 'threat_intel' },
        { key: 'kev',        label: 'KEV',            param: 'kev', type: 'select', static: _KEV_STATIC, placeholder: 'Any', group: 'threat_intel' },
        { key: 'ci_service', label: 'CI Service',     param: 'ci_service', type: 'select', populate: 'ci_services', placeholder: 'All', group: 'cicd' },
        { key: 'ci_branch',  label: 'Branch',         param: 'ci_branch', type: 'datalist', populate: 'ci_branches', populateDatalist: function (id, d) { _dlPopulate(id, d, 'ci_branches'); }, placeholder: 'Branch...', group: 'cicd' },
        { key: 'ci_image',   label: 'Image',          param: 'ci_image', type: 'datalist', populate: 'ci_images', populateDatalist: function (id, d) { _dlPopulate(id, d, 'ci_images'); }, placeholder: 'Image...', group: 'cicd' },
        { key: 'ci_build_number', label: 'Build #', param: 'ci_build_number', type: 'text', placeholder: 'Build #...', group: 'cicd' },
        { key: 'package_name', label: 'Package',     param: 'package_name', type: 'datalist', populate: 'packages', populateDatalist: function (id, d) { _dlPopulate(id, d, 'packages'); }, placeholder: 'Package...', group: 'infra' },
        { key: 'resource_type', label: 'Resource Type', param: 'resource_type', type: 'select', populate: 'resource_types', placeholder: 'All', group: 'infra' },
        { key: 'category',   label: 'Category',       param: 'category', type: 'select', populate: 'categories', placeholder: 'All', group: 'compliance' },
    ],
};

/* ══════════════════════════════════════════════════════════════════
   CS_FIND — Findings sub-tab filters
   ══════════════════════════════════════════════════════════════════ */

var CS_FIND_CONFIG = {
    scannerId: 'trivy',
    defaults: ['status', 'severity', 'team_id'],
    filters: [
        { key: 'status',     label: 'Status',    param: 'status',   type: 'select', static: _STATUS_STATIC,   placeholder: 'Open', group: 'compliance' },
        { key: 'severity',   label: 'Severity',  param: 'severity', type: 'select', static: _SEVERITY_STATIC, placeholder: 'All', group: 'compliance' },
        { key: 'team_id',    label: 'Team',       param: 'team_id', type: 'select', populate: 'teams', mapItems: _ownerMapper, valueKey: 'value', labelKey: 'label', placeholder: 'All Teams', group: 'ownership' },
        { key: 'service_id', label: 'Service',    param: 'service_id', type: 'select', populate: 'services', mapItems: _ownerMapper, valueKey: 'value', labelKey: 'label', placeholder: 'All Services', group: 'ownership' },
        { key: 'environment', label: 'Environment', param: 'environment', type: 'select', populate: 'environments', placeholder: 'All', group: 'infra' },
        { key: 'epss_min',   label: 'EPSS ≥',    param: 'epss_min', type: 'select', static: _EPSS_STATIC, placeholder: 'Any EPSS', group: 'threat_intel' },
        { key: 'kev',        label: 'KEV',         param: 'kev', type: 'select', static: _KEV_STATIC, placeholder: 'Any', group: 'threat_intel' },
        { key: 'ci_image',   label: 'Image',       param: 'ci_image', type: 'datalist', populate: 'ci_images', populateDatalist: function (id, d) { _dlPopulate(id, d, 'ci_images'); }, placeholder: 'Image...', group: 'cicd' },
        { key: 'package_name', label: 'Package',  param: 'package_name', type: 'datalist', populate: 'packages', populateDatalist: function (id, d) { _dlPopulate(id, d, 'packages'); }, placeholder: 'Package...', group: 'infra' },
    ],
};

/* ── Export ────────────────────────────────────────────────────── */

window.FILTER_CONFIGS = {
    CS_EXEC: CS_EXEC_CONFIG,
    CS_FIND: CS_FIND_CONFIG,
};
