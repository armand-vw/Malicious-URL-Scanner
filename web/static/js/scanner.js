/* Malicious URL Scanner — Client-Side Logic */

document.addEventListener('DOMContentLoaded', () => {
    /* ------------------------------------------------------------------
       DOM References
       ------------------------------------------------------------------ */

    const tabs = document.querySelectorAll('.tab');
    const tabContents = document.querySelectorAll('.tab-content');

    const scanForm = document.getElementById('scan-form');
    const urlInput = document.getElementById('url-input');
    const scanBtn = document.getElementById('scan-btn');

    const batchForm = document.getElementById('batch-form');
    const batchInput = document.getElementById('batch-input');
    const batchScanBtn = document.getElementById('batch-scan-btn');
    const urlCount = document.getElementById('url-count');

    const loadingEl = document.getElementById('loading');
    const batchProgress = document.getElementById('batch-progress');
    const progressFill = document.getElementById('progress-fill');
    const progressText = document.getElementById('progress-text');
    const resultsEl = document.getElementById('results');
    const errorEl = document.getElementById('error');

    /* ------------------------------------------------------------------
       Tab Switching
       ------------------------------------------------------------------ */

    tabs.forEach((tab) => {
        tab.addEventListener('click', () => {
            tabs.forEach((t) => t.classList.remove('active'));
            tabContents.forEach((c) => c.classList.remove('active'));

            tab.classList.add('active');
            const target = document.getElementById('tab-' + tab.dataset.tab);
            if (target) target.classList.add('active');
        });
    });

    /* ------------------------------------------------------------------
       Batch URL Counter
       ------------------------------------------------------------------ */

    batchInput.addEventListener('input', () => {
        const count = getBatchUrls().length;
        urlCount.textContent = count + ' URL' + (count !== 1 ? 's' : '');
    });

    /* ------------------------------------------------------------------
       Single URL Scan
       ------------------------------------------------------------------ */

    scanForm.addEventListener('submit', async (e) => {
        e.preventDefault();
        const url = urlInput.value.trim();
        if (!url) return;

        clearState();
        setLoading(true);

        try {
            const result = await scanSingle(url);
            renderResults([result]);
        } catch (err) {
            showError(err.message || 'Scan failed. Please check the URL and try again.');
        } finally {
            setLoading(false);
        }
    });

    /* ------------------------------------------------------------------
       Batch Scan
       ------------------------------------------------------------------ */

    batchForm.addEventListener('submit', async (e) => {
        e.preventDefault();
        const urls = getBatchUrls();
        if (urls.length === 0) return;
        if (urls.length > 100) {
            showError('Maximum 100 URLs allowed in a single batch.');
            return;
        }

        clearState();
        setLoading(true);
        showBatchProgress(0, urls.length);

        const allResults = [];
        let completed = 0;

        try {
            for (let i = 0; i < urls.length; i += 5) {
                const chunk = urls.slice(i, i + 5);
                const res = await fetch('/api/scan/batch', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ urls: chunk }),
                });

                if (!res.ok) {
                    const errData = await res.json().catch(() => ({}));
                    throw new Error(errData.detail || 'Server error (HTTP ' + res.status + ')');
                }

                const data = await res.json();
                allResults.push(...data);
                completed += chunk.length;
                showBatchProgress(completed, urls.length);
            }

            // Sort: highest risk first
            allResults.sort((a, b) => b.final_score - a.final_score);
            renderResults(allResults);
        } catch (err) {
            showError(err.message || 'Batch scan failed.');
        } finally {
            setLoading(false);
            hideBatchProgress();
        }
    });

    /* ------------------------------------------------------------------
       API Calls
       ------------------------------------------------------------------ */

    async function scanSingle(url) {
        const res = await fetch('/api/scan', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ url }),
        });

        if (!res.ok) {
            const errData = await res.json().catch(() => ({}));
            throw new Error(errData.detail || 'Server error (HTTP ' + res.status + ')');
        }

        return res.json();
    }

    /* ------------------------------------------------------------------
       Rendering
       ------------------------------------------------------------------ */

    function renderResults(results) {
        const html = results.map((r) => buildResultCard(r)).join('');
        resultsEl.innerHTML = html;

        document.querySelectorAll('.detail-toggle').forEach((btn) => {
            btn.addEventListener('click', () => {
                const card = btn.closest('.result-card');
                const details = card.querySelector('.details');
                const isHidden = details.classList.contains('hidden');
                details.classList.toggle('hidden');
                btn.textContent = isHidden ? 'Hide Details' : 'Show Details';
            });
        });
    }

    function buildResultCard(r) {
        const scoreColor =
            r.final_score <= 30
                ? 'var(--success)'
                : r.final_score <= 69
                    ? 'var(--warning)'
                    : 'var(--danger)';

        const componentsHtml = r.components
            .map((c) => {
                const cScoreColor =
                    c.score <= 30
                        ? 'var(--success)'
                        : c.score <= 69
                            ? 'var(--warning)'
                            : 'var(--danger)';

                const detailsHtml = c.details
                    .map((d) => '<li>' + escapeHtml(d) + '</li>')
                    .join('');

                return (
                    '<div class="component">' +
                    '<div class="component-header">' +
                    '<span class="component-name">' +
                    escapeHtml(c.name) +
                    '</span>' +
                    '<span class="component-status">' +
                    escapeHtml(c.status) +
                    '</span>' +
                    '<span class="component-score" style="color:' +
                    (c.status === 'skipped' ? 'var(--text-muted)' : cScoreColor) +
                    '">' +
                    c.score +
                    '/100</span>' +
                    '</div>' +
                    '<ul class="component-details">' +
                    (detailsHtml || '<li>No issues found</li>') +
                    '</ul>' +
                    '</div>'
                );
            })
            .join('');

        return (
            '<div class="result-card">' +
            '<div class="result-header">' +
            '<span class="result-url">' +
            escapeHtml(r.normalized_url) +
            '</span>' +
            '<span class="risk-badge risk-' +
            r.risk_level +
            '">' +
            escapeHtml(r.risk_level) +
            '</span>' +
            '</div>' +
            '<div class="score-bar-wrapper">' +
            '<div class="score-bar">' +
            '<div class="score-fill" style="width:' +
            r.final_score +
            '%; background:' +
            scoreColor +
            ';"></div>' +
            '</div>' +
            '<span class="score-text">Risk Score: ' +
            r.final_score +
            ' / 100</span>' +
            '</div>' +
            '<p class="result-summary">' +
            escapeHtml(r.summary) +
            '</p>' +
            '<button class="detail-toggle">Show Details</button>' +
            '<div class="details hidden">' +
            componentsHtml +
            '</div>' +
            '<div class="scan-duration">Scanned in ' +
            r.scan_duration_ms.toFixed(0) +
            ' ms</div>' +
            '</div>'
        );
    }

    /* ------------------------------------------------------------------
       Utils
       ------------------------------------------------------------------ */

    function getBatchUrls() {
        return batchInput.value
            .split('\n')
            .map((l) => l.trim())
            .filter(Boolean);
    }

    function setLoading(show) {
        loadingEl.classList.toggle('hidden', !show);
        scanBtn.disabled = show;
        batchScanBtn.disabled = show;
    }

    function showError(msg) {
        errorEl.textContent = msg;
        errorEl.classList.remove('hidden');
    }

    function hideError() {
        errorEl.classList.add('hidden');
    }

    function clearState() {
        hideError();
        resultsEl.innerHTML = '';
    }

    function showBatchProgress(done, total) {
        batchProgress.classList.remove('hidden');
        progressFill.style.width = total > 0 ? (done / total) * 100 + '%' : '0%';
        progressText.textContent = done + ' / ' + total;
    }

    function hideBatchProgress() {
        batchProgress.classList.add('hidden');
    }

    function escapeHtml(str) {
        const div = document.createElement('div');
        div.appendChild(document.createTextNode(str));
        return div.innerHTML;
    }

    /* ------------------------------------------------------------------
       Keyboard Shortcut
       ------------------------------------------------------------------ */

    urlInput.addEventListener('keydown', (e) => {
        if (e.key === 'Enter') {
            e.preventDefault();
            scanForm.dispatchEvent(new Event('submit'));
        }
    });
});
