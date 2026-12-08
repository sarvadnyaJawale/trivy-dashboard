/**
 * Trivy Dashboard — Chart Factory
 * Chart.js helpers: exec line chart, resource bar chart, crosshair plugin, theme sync.
 */

/* ── Crosshair Plugin ─────────────────────────────────────────── */
var crosshairPlugin = {
    id: 'crosshair',
    afterDraw: function (chart) {
        if (chart._active && chart._active.length) {
            var ctx = chart.ctx;
            var x = chart._active[0].element.x;
            var top = chart.chartArea.top;
            var bottom = chart.chartArea.bottom;
            ctx.save();
            ctx.beginPath();
            ctx.moveTo(x, top);
            ctx.lineTo(x, bottom);
            ctx.lineWidth = 1;
            ctx.strokeStyle = _factoryTheme().crosshair;
            ctx.setLineDash([4, 4]);
            ctx.stroke();
            ctx.restore();
        }
    },
};

/* ── Dataset Colors ───────────────────────────────────────────── */
var DATASET_COLORS = {
    open:       { border: '#ef4444', bg: 'rgba(239,68,68,0.15)' },
    resolved:   { border: '#10b981', bg: 'rgba(16,185,129,0.15)' },
    suppressed: { border: '#f59e0b', bg: 'rgba(245,158,11,0.15)' },
};

var SQUAD_PALETTE = [
    '#0ea5e9', '#8b5cf6', '#06b6d4', '#f43f5e', '#22c55e',
    '#f97316', '#a855f7', '#14b8a6', '#ec4899', '#eab308',
];

/* ── Theme Helpers ────────────────────────────────────────────── */
function _isDarkTheme() {
    return document.documentElement.getAttribute('data-theme') === 'dark';
}

function _factoryTheme() {
    var dark = _isDarkTheme();
    return {
        grid:       dark ? 'rgba(255,255,255,0.06)' : 'rgba(0,0,0,0.04)',
        tick:       dark ? '#94a3b8' : undefined,
        legend:     dark ? '#cbd5e1' : undefined,
        pointBorder: dark ? '#1e293b' : '#fff',
        crosshair:  dark ? 'rgba(255,255,255,0.15)' : 'rgba(0,0,0,0.12)',
        tooltipBg:  dark ? '#1e293b' : '#fff',
        tooltipText: dark ? '#e2e8f0' : '#1f2937',
    };
}

/* ── Create Exec Line Chart ───────────────────────────────────── */
function createExecLineChart(canvas, groups, opts) {
    opts = opts || {};
    var theme = _factoryTheme();

    var labels = groups.labels || [];
    var datasets = (groups.datasets || []).map(function (ds, idx) {
        var palette = ds.color || DATASET_COLORS[ds.key] || {};
        return {
            label: ds.label || ds.key || ('Series ' + idx),
            data: ds.data || [],
            borderColor: palette.border || SQUAD_PALETTE[idx % SQUAD_PALETTE.length],
            backgroundColor: palette.bg || 'transparent',
            borderWidth: 2,
            pointRadius: 3,
            pointHoverRadius: 5,
            pointBorderColor: theme.pointBorder,
            pointBackgroundColor: palette.border || SQUAD_PALETTE[idx % SQUAD_PALETTE.length],
            tension: 0.3,
            fill: !!ds.fill,
        };
    });

    return new Chart(canvas, {
        type: 'line',
        data: { labels: labels, datasets: datasets },
        plugins: [crosshairPlugin],
        options: {
            responsive: true,
            maintainAspectRatio: false,
            interaction: { mode: 'index', intersect: false },
            plugins: {
                legend: {
                    position: 'top',
                    labels: {
                        color: theme.legend,
                        usePointStyle: true,
                        pointStyle: 'circle',
                        padding: 16,
                        font: { size: 12 },
                    },
                },
                tooltip: {
                    backgroundColor: theme.tooltipBg,
                    titleColor: theme.tooltipText,
                    bodyColor: theme.tooltipText,
                    borderColor: _isDarkTheme() ? 'rgba(255,255,255,0.1)' : 'rgba(0,0,0,0.08)',
                    borderWidth: 1,
                    cornerRadius: 8,
                    padding: 10,
                    callbacks: opts.tooltipCallbacks || {},
                },
            },
            scales: {
                x: {
                    grid: { display: false },
                    ticks: { color: theme.tick, maxRotation: 45, font: { size: 11 } },
                },
                y: {
                    beginAtZero: true,
                    grid: { color: theme.grid },
                    ticks: { color: theme.tick, font: { size: 11 } },
                    title: opts.yTitle ? { display: true, text: opts.yTitle, color: theme.tick } : {},
                },
            },
        },
    });
}

/* ── Create Squad Resource Chart (stacked bar) ────────────────── */
function createSquadResourceChart(canvas, series) {
    var theme = _factoryTheme();
    var labels = series.labels || [];
    var datasets = (series.datasets || []).map(function (ds, idx) {
        return {
            label: ds.label || ('Group ' + idx),
            data: ds.data || [],
            backgroundColor: SQUAD_PALETTE[idx % SQUAD_PALETTE.length],
            borderRadius: 4,
            borderSkipped: false,
        };
    });

    return new Chart(canvas, {
        type: 'bar',
        data: { labels: labels, datasets: datasets },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            plugins: {
                legend: {
                    position: 'top',
                    labels: { color: theme.legend, usePointStyle: true, padding: 12, font: { size: 11 } },
                },
                tooltip: {
                    backgroundColor: theme.tooltipBg,
                    titleColor: theme.tooltipText,
                    bodyColor: theme.tooltipText,
                    borderWidth: 1,
                    cornerRadius: 6,
                },
            },
            scales: {
                x: {
                    stacked: true,
                    grid: { display: false },
                    ticks: { color: theme.tick, font: { size: 11 } },
                },
                y: {
                    stacked: true,
                    beginAtZero: true,
                    grid: { color: theme.grid },
                    ticks: { color: theme.tick, font: { size: 11 } },
                },
            },
        },
    });
}

/* ── Destroy helper ───────────────────────────────────────────── */
function unregisterFactoryChart(chart) {
    if (chart && typeof chart.destroy === 'function') {
        chart.destroy();
    }
    return null;
}

/* ── Render helper (destroy-then-create) ──────────────────────── */
function renderExecChart(existing, canvasId, groups, opts) {
    existing = unregisterFactoryChart(existing);
    var canvas = document.getElementById(canvasId);
    if (!canvas) return null;
    return createExecLineChart(canvas, groups, opts);
}

/* ── Theme Sync ───────────────────────────────────────────────── */
window.addEventListener('theme-changed', function () {
    if (typeof Chart !== 'undefined') {
        Object.keys(Chart.instances || {}).forEach(function (id) {
            var chart = Chart.instances[id];
            if (!chart) return;
            var t = _factoryTheme();
            var o = chart.options;
            if (o.scales && o.scales.y) {
                if (o.scales.y.grid) o.scales.y.grid.color = t.grid;
                if (o.scales.y.ticks) o.scales.y.ticks.color = t.tick;
            }
            if (o.scales && o.scales.x && o.scales.x.ticks) {
                o.scales.x.ticks.color = t.tick;
            }
            if (o.plugins && o.plugins.legend && o.plugins.legend.labels) {
                o.plugins.legend.labels.color = t.legend;
            }
            chart.data.datasets.forEach(function (ds) {
                if (ds.pointBorderColor !== undefined) ds.pointBorderColor = t.pointBorder;
            });
            chart.update('none');
        });
    }
});
