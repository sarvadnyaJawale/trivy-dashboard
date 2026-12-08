/**
 * Trivy Dashboard — API Client
 * JWT-authenticated fetch wrapper with rate-limit retry and AbortController.
 */
var ApiClient = (function () {
    'use strict';

    function ApiClient() {
        this._base = '';
        this._inflight = new Map();
    }

    ApiClient.prototype._token = function () {
        try { return localStorage.getItem('access_token') || ''; }
        catch (e) { return ''; }
    };

    ApiClient.prototype._headers = function (extra) {
        var h = { 'Content-Type': 'application/json' };
        var tok = this._token();
        if (tok) h['Authorization'] = 'Bearer ' + tok;
        if (extra) Object.assign(h, extra);
        return h;
    };

    ApiClient.prototype.request = function (method, path, opts) {
        opts = opts || {};
        var url = this._base + path;
        if (opts.params) {
            var qs = new URLSearchParams();
            Object.keys(opts.params).forEach(function (k) {
                var v = opts.params[k];
                if (v !== undefined && v !== null && v !== '') qs.set(k, v);
            });
            var q = qs.toString();
            if (q) url += (url.indexOf('?') >= 0 ? '&' : '?') + q;
        }

        var abortKey = opts.abortKey || null;
        if (abortKey) {
            var prev = this._inflight.get(abortKey);
            if (prev) prev.abort();
        }
        var controller = new AbortController();
        if (abortKey) this._inflight.set(abortKey, controller);

        var self = this;
        var attempt = 0;
        var maxRetries = opts.retries || 1;

        function doFetch() {
            return fetch(url, {
                method: method,
                headers: self._headers(opts.headers),
                body: opts.body ? JSON.stringify(opts.body) : undefined,
                signal: controller.signal,
            }).then(function (resp) {
                if (resp.status === 429 && attempt < maxRetries) {
                    attempt++;
                    var delay = Math.min(1000 * Math.pow(2, attempt), 8000);
                    return new Promise(function (resolve) {
                        setTimeout(resolve, delay);
                    }).then(doFetch);
                }
                if (resp.status === 401) {
                    localStorage.removeItem('access_token');
                    window.location.href = '/login';
                    return Promise.reject(new Error('Unauthorized'));
                }
                if (!resp.ok) {
                    return resp.json().catch(function () { return {}; }).then(function (body) {
                        var err = new Error(body.error || body.msg || 'Request failed');
                        err.status = resp.status;
                        throw err;
                    });
                }
                return resp.json();
            }).finally(function () {
                if (abortKey) self._inflight.delete(abortKey);
            });
        }

        return doFetch();
    };

    ApiClient.prototype.get = function (path, params, opts) {
        return this.request('GET', path, Object.assign({ params: params }, opts || {}));
    };

    ApiClient.prototype.post = function (path, body, opts) {
        return this.request('POST', path, Object.assign({ body: body }, opts || {}));
    };

    /* ── Dashboard API helpers ──────────────────────────────────── */

    ApiClient.prototype.getExecFilters = function (params) {
        return this.get('/api/dashboard/exec-filters', params, { abortKey: 'exec-filters' });
    };

    ApiClient.prototype.getExecSummary = function (params) {
        return this.get('/api/dashboard/exec-summary', params, { abortKey: 'exec-summary' });
    };

    ApiClient.prototype.getExecFindings = function (params) {
        return this.get('/api/dashboard/exec-findings', params, { abortKey: 'exec-findings' });
    };

    ApiClient.prototype.getExecTopBuilds = function (params) {
        return this.get('/api/dashboard/exec-top-builds', params, { abortKey: 'exec-top-builds' });
    };

    ApiClient.prototype.getExecTimeline = function (fingerprint) {
        return this.get('/api/dashboard/exec-timeline/' + encodeURIComponent(fingerprint));
    };

    ApiClient.prototype.getFilterCascade = function (params) {
        return this.get('/api/filter-cascade', params);
    };

    /* ── Findings API helpers ───────────────────────────────────── */

    ApiClient.prototype.getFindings = function (params) {
        return this.get('/api/findings', params, { abortKey: 'findings' });
    };

    ApiClient.prototype.getFindingsSummary = function () {
        return this.get('/api/findings/summary');
    };

    ApiClient.prototype.getFindingsFilters = function () {
        return this.get('/api/findings/filters');
    };

    ApiClient.prototype.getFindingRaw = function (findingId) {
        return this.get('/api/findings/' + encodeURIComponent(findingId));
    };

    /* ── Finding lifecycle ──────────────────────────────────────── */

    ApiClient.prototype.suppressFinding = function (findingId, body) {
        return this.post('/api/findings/' + findingId + '/suppress', body || {});
    };

    ApiClient.prototype.resolveFinding = function (findingId) {
        return this.post('/api/findings/' + findingId + '/resolve');
    };

    ApiClient.prototype.reopenFinding = function (findingId) {
        return this.post('/api/findings/' + findingId + '/reopen');
    };

    /* ── Trivy status ───────────────────────────────────────────── */

    ApiClient.prototype.getTrivyStatus = function () {
        return this.get('/api/v1/trivy/status');
    };

    return ApiClient;
})();

var api = new ApiClient();
