import { auditDomain, ISSUE_DESCRIPTIONS } from './grader-core.mjs';
import {
    checkSaasStatus,
    checkOssPackageRisk,
    searchHnBuyingIntent,
    searchAppleAppStore,
    searchApplePodcasts,
    sanitizeHttpUrl,
} from './tools-core.mjs';

/* -------------------------------------------------------------------------- */
/* DOM Helpers (Strictly XSS-Safe: createElement + textContent only)          */
/* -------------------------------------------------------------------------- */

function createEl(tag, className, text) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined && text !== null) {
        node.textContent = String(text);
    }
    return node;
}

function createSafeLink(url, className, label) {
    const safe = sanitizeHttpUrl(url);
    if (!safe) return null;
    const anchor = createEl('a', className, label);
    anchor.href = safe;
    anchor.target = '_blank';
    anchor.rel = 'noopener noreferrer';
    return anchor;
}

function createSafeImage(url, className, altText) {
    const safe = sanitizeHttpUrl(url);
    if (!safe) return null;
    const img = document.createElement('img');
    img.className = className;
    img.src = safe;
    img.alt = String(altText || '');
    img.loading = 'lazy';
    img.decoding = 'async';
    return img;
}

function setStatus(statusEl, message, isError = false) {
    if (!statusEl) return;
    if (!message) {
        statusEl.hidden = true;
        statusEl.textContent = '';
        statusEl.classList.remove('is-error');
        return;
    }
    statusEl.hidden = false;
    statusEl.textContent = message;
    statusEl.classList.toggle('is-error', isError);
}

function getRiskPillClass(risk) {
    if (risk === 'LOW') return 'pill pill-low';
    if (risk === 'MEDIUM') return 'pill pill-medium';
    return 'pill pill-high';
}

function getScoreDialClass(score) {
    if (score >= 80) return 'score-dial score-high';
    if (score >= 50) return 'score-dial score-mid';
    return 'score-dial score-low';
}

function createStatusPill(label, variant) {
    const variantClass =
        variant === 'ok'
            ? 'pill-low'
            : variant === 'warn'
              ? 'pill-medium'
              : variant === 'bad'
                ? 'pill-high'
                : 'pill-neutral';
    return createEl('span', `pill ${variantClass}`, label);
}

function buildCheckCard({ title, badgeLabel, badgeVariant, primaryValue, subText, codeText, items, linkUrl, linkLabel }) {
    const card = createEl('article', 'check-card');

    const head = createEl('div', 'check-card-head');
    head.appendChild(createEl('h3', 'check-title', title));
    head.appendChild(createStatusPill(badgeLabel, badgeVariant));
    card.appendChild(head);

    if (primaryValue) {
        card.appendChild(createEl('div', 'check-value', primaryValue));
    }
    if (subText) {
        card.appendChild(createEl('p', 'check-sub', subText));
    }
    if (codeText) {
        card.appendChild(createEl('pre', 'dns-code', codeText));
    }
    if (Array.isArray(items) && items.length > 0) {
        const ul = createEl('ul', 'issue-list');
        for (const item of items) {
            ul.appendChild(createEl('li', '', item));
        }
        card.appendChild(ul);
    }
    if (linkUrl && linkLabel) {
        const safeAnchor = createSafeLink(linkUrl, 'actor-link', linkLabel);
        if (safeAnchor) card.appendChild(safeAnchor);
    }

    return card;
}

/* -------------------------------------------------------------------------- */
/* Accessible Tab Switching                                                   */
/* -------------------------------------------------------------------------- */

const tabButtons = Array.from(document.querySelectorAll('.tool-tab'));
const tabPanels = new Map(
    tabButtons.map((btn) => [btn.getAttribute('data-tab'), document.getElementById(btn.getAttribute('aria-controls') || '')]),
);

function activateTab(tabKey, focusTab = false) {
    for (const btn of tabButtons) {
        const key = btn.getAttribute('data-tab');
        const active = key === tabKey;
        btn.classList.toggle('is-active', active);
        btn.setAttribute('aria-selected', active ? 'true' : 'false');
        btn.tabIndex = active ? 0 : -1;
        const panel = tabPanels.get(key);
        if (panel) {
            panel.hidden = !active;
        }
        if (active && focusTab) {
            btn.focus();
        }
    }
}

for (let i = 0; i < tabButtons.length; i += 1) {
    const btn = tabButtons[i];
    btn.addEventListener('click', () => {
        const key = btn.getAttribute('data-tab');
        if (key) activateTab(key);
    });
    btn.addEventListener('keydown', (event) => {
        if (event.key !== 'ArrowRight' && event.key !== 'ArrowLeft') return;
        event.preventDefault();
        const dir = event.key === 'ArrowRight' ? 1 : -1;
        const nextIndex = (i + dir + tabButtons.length) % tabButtons.length;
        const nextKey = tabButtons[nextIndex].getAttribute('data-tab');
        if (nextKey) activateTab(nextKey, true);
    });
}

/* -------------------------------------------------------------------------- */
/* Tool #1: Email & DMARC Grader                                              */
/* -------------------------------------------------------------------------- */

const emailForm = document.getElementById('audit-form');
const emailInput = document.getElementById('domain-input');
const emailSubmit = document.getElementById('audit-submit');
const emailStatus = document.getElementById('email-status');
const emailResultSection = document.getElementById('email-result-section');
const emailResultMount = document.getElementById('email-result-mount');

function renderEmailReport(report) {
    if (!emailResultMount || !emailResultSection) return;
    const fragment = document.createDocumentFragment();

    const summaryCard = createEl('div', 'result-summary-card');
    const dial = createEl('div', getScoreDialClass(report.deliverabilityScore));
    dial.appendChild(createEl('span', 'score-number', String(report.deliverabilityScore)));
    dial.appendChild(createEl('span', 'score-den', '/ 100'));
    summaryCard.appendChild(dial);

    const meta = createEl('div', 'summary-meta');
    const domainRow = createEl('div', 'summary-domain-row');
    domainRow.appendChild(createEl('h2', 'summary-domain', report.domain));
    domainRow.appendChild(createEl('span', getRiskPillClass(report.spoofingRisk), `Spoofing Risk: ${report.spoofingRisk}`));
    domainRow.appendChild(createEl('span', 'pill pill-neutral', `Provider: ${report.emailProvider}`));
    meta.appendChild(domainRow);
    meta.appendChild(createEl('p', 'summary-hook', report.outreachHook));
    summaryCard.appendChild(meta);
    fragment.appendChild(summaryCard);

    const grid = createEl('div', 'checks-grid');

    grid.appendChild(
        buildCheckCard({
            title: 'MX & Email Provider',
            badgeLabel: report.mxHosts.length > 0 ? 'ACTIVE' : 'MISSING',
            badgeVariant: report.mxHosts.length > 0 ? 'ok' : 'bad',
            primaryValue: report.emailProvider,
            subText:
                report.mxHosts.length > 0
                    ? `${report.mxHosts.length} MX host(s) resolved via DoH.`
                    : 'No MX hosts found for inbound email.',
            codeText: report.mxHosts.length > 0 ? report.mxHosts.join('\n') : null,
        }),
    );

    let spfBadge = 'MISSING';
    let spfVariant = 'bad';
    if (report.hasSpf) {
        if (report.exceedsRfcLimit || report.spfQualifier === '+all') {
            spfBadge = 'RISK';
            spfVariant = 'bad';
        } else if (report.spfQualifier === '-all' || report.spfQualifier === '~all') {
            spfBadge = 'PASS';
            spfVariant = 'ok';
        } else {
            spfBadge = 'WEAK';
            spfVariant = 'warn';
        }
    }

    grid.appendChild(
        buildCheckCard({
            title: 'SPF & RFC 7208 Lookups',
            badgeLabel: spfBadge,
            badgeVariant: spfVariant,
            primaryValue: report.hasSpf
                ? `${report.spfLookupCount} / 10 DNS lookups (${report.spfQualifier})`
                : 'No v=spf1 record',
            subText: report.hasSpf
                ? report.exceedsRfcLimit
                    ? 'Exceeds RFC 7208 limit (10). Receiving servers may return PermError.'
                    : `Within RFC 7208 limit. Includes: ${report.spfIncludes.length > 0 ? report.spfIncludes.join(', ') : 'none'}`
                : 'Publish an SPF TXT record authorizing your sending infrastructure.',
            codeText: report.spfRecord,
        }),
    );

    let dmarcBadge = 'MISSING';
    let dmarcVariant = 'bad';
    if (report.hasDmarc) {
        if (report.dmarcPolicy === 'reject') {
            dmarcBadge = 'ENFORCED';
            dmarcVariant = 'ok';
        } else if (report.dmarcPolicy === 'quarantine') {
            dmarcBadge = 'PARTIAL';
            dmarcVariant = 'warn';
        } else {
            dmarcBadge = 'MONITOR';
            dmarcVariant = 'warn';
        }
    }

    grid.appendChild(
        buildCheckCard({
            title: 'DMARC Policy & Reporting',
            badgeLabel: dmarcBadge,
            badgeVariant: dmarcVariant,
            primaryValue: report.hasDmarc
                ? `p=${report.dmarcPolicy}${report.dmarcPct !== null ? ` (pct=${report.dmarcPct}%)` : ''}`
                : 'No _dmarc record',
            subText: report.hasDmarc
                ? `Aggregate RUA reporting: ${report.hasDmarcReporting ? 'Configured' : 'Not configured'}`
                : 'Add a _dmarc TXT record starting with p=none + rua=mailto: reporting.',
            codeText: report.dmarcRecord,
        }),
    );

    grid.appendChild(
        buildCheckCard({
            title: 'DKIM Selectors',
            badgeLabel: report.dkimSelectorsFound.length > 0 ? 'FOUND' : 'UNVERIFIED',
            badgeVariant: report.dkimSelectorsFound.length > 0 ? 'ok' : 'warn',
            primaryValue:
                report.dkimSelectorsFound.length > 0
                    ? report.dkimSelectorsFound.join(', ')
                    : 'No common selector detected',
            subText: 'Checked standard selectors: google, selector1, selector2, k1, s1, default, mail, dkim.',
        }),
    );

    grid.appendChild(
        buildCheckCard({
            title: 'BIMI & MTA-STS',
            badgeLabel: report.hasMtaSts || report.hasBimi ? 'ACTIVE' : 'OPTIONAL',
            badgeVariant: report.hasMtaSts && report.hasBimi ? 'ok' : 'neutral',
            primaryValue:
                report.hasMtaSts && report.hasBimi
                    ? 'Full Transport + Brand'
                    : report.hasMtaSts
                      ? 'MTA-STS Active'
                      : report.hasBimi
                        ? 'BIMI Active'
                        : 'Not Configured',
            items: [
                `MTA-STS (_mta-sts): ${report.hasMtaSts ? 'Enabled (v=STSv1)' : 'Not detected'}`,
                `BIMI (default._bimi): ${report.hasBimi ? 'Enabled (v=BIMI1)' : 'Not detected'}`,
            ],
        }),
    );

    const issueMessages =
        report.issues.length > 0
            ? report.issues.map((code) => ISSUE_DESCRIPTIONS[code] || code)
            : ['All core email authentication checks (MX, SPF, DMARC, DKIM) passed.'];

    grid.appendChild(
        buildCheckCard({
            title: 'Actionable Findings',
            badgeLabel: report.issues.length === 0 ? 'CLEAN' : `${report.issues.length} ISSUE(S)`,
            badgeVariant: report.issues.length === 0 ? 'ok' : report.issues.length <= 2 ? 'warn' : 'bad',
            items: issueMessages,
        }),
    );

    fragment.appendChild(grid);
    emailResultMount.replaceChildren(fragment);
    emailResultSection.hidden = false;
}

async function runEmailAudit(rawValue) {
    if (!emailSubmit || !emailResultSection) return;
    emailSubmit.disabled = true;
    emailSubmit.textContent = 'Auditing DNS...';
    setStatus(emailStatus, 'Querying Cloudflare DNS-over-HTTPS (MX, SPF, DMARC, DKIM, BIMI, MTA-STS)...', false);

    try {
        const report = await auditDomain(rawValue);
        if (report.status !== 'ok') {
            emailResultSection.hidden = true;
            if (emailResultMount) emailResultMount.replaceChildren();
            setStatus(emailStatus, report.errorMessage || 'Unable to audit domain.', true);
            return;
        }
        setStatus(emailStatus, '');
        renderEmailReport(report);
    } catch (err) {
        emailResultSection.hidden = true;
        if (emailResultMount) emailResultMount.replaceChildren();
        const msg = err instanceof Error ? err.message : 'Unexpected DNS-over-HTTPS error.';
        setStatus(emailStatus, `Audit failed: ${msg}`, true);
    } finally {
        emailSubmit.disabled = false;
        emailSubmit.textContent = 'Run Free Audit';
    }
}

if (emailForm && emailInput) {
    emailForm.addEventListener('submit', (event) => {
        event.preventDefault();
        void runEmailAudit(emailInput.value);
    });
}

/* -------------------------------------------------------------------------- */
/* Tool #2: Live SaaS Outage & Status Checker                                 */
/* -------------------------------------------------------------------------- */

const statusForm = document.getElementById('status-form');
const statusInput = document.getElementById('status-input');
const statusSubmit = document.getElementById('status-submit');
const saasStatusMsg = document.getElementById('saas-status-msg');
const saasResultSection = document.getElementById('saas-result-section');
const saasResultMount = document.getElementById('saas-result-mount');

function getIndicatorVariant(indicator) {
    if (indicator === 'none') return 'ok';
    if (indicator === 'minor') return 'warn';
    return 'bad';
}

function renderSaasReport(report) {
    if (!saasResultMount || !saasResultSection) return;
    const fragment = document.createDocumentFragment();

    const summaryCard = createEl('div', 'result-summary-card');
    const dial = createEl('div', getScoreDialClass(report.reliabilityScore));
    dial.appendChild(createEl('span', 'score-number', String(report.reliabilityScore)));
    dial.appendChild(createEl('span', 'score-den', '/ 100'));
    summaryCard.appendChild(dial);

    const meta = createEl('div', 'summary-meta');
    const row = createEl('div', 'summary-domain-row');
    row.appendChild(createEl('h2', 'summary-domain', report.serviceName));
    row.appendChild(
        createStatusPill(
            report.isDegraded ? `Impact: ${report.indicator.toUpperCase()}` : 'OPERATIONAL',
            getIndicatorVariant(report.indicator),
        ),
    );
    row.appendChild(createEl('span', 'pill pill-neutral', `${report.totalComponents} Components`));
    meta.appendChild(row);
    meta.appendChild(createEl('p', 'summary-hook', report.summaryText));
    const statusLink = createSafeLink(report.statusUrl, 'actor-link', 'Open Official Statuspage \u2197');
    if (statusLink) meta.appendChild(statusLink);
    summaryCard.appendChild(meta);
    fragment.appendChild(summaryCard);

    const grid = createEl('div', 'checks-grid');

    grid.appendChild(
        buildCheckCard({
            title: 'Overall Indicator',
            badgeLabel: report.indicator.toUpperCase(),
            badgeVariant: getIndicatorVariant(report.indicator),
            primaryValue: report.statusDescription,
            subText: `Checked ${report.serviceKey} at ${report.checkedAt.slice(0, 19).replace('T', ' ')} UTC`,
        }),
    );

    grid.appendChild(
        buildCheckCard({
            title: 'Degraded Components',
            badgeLabel: report.degradedComponentsCount === 0 ? 'ALL HEALTHY' : `${report.degradedComponentsCount} AFFECTED`,
            badgeVariant: report.degradedComponentsCount === 0 ? 'ok' : 'bad',
            primaryValue: `${report.degradedComponentsCount} / ${report.totalComponents} degraded`,
            items:
                report.degradedComponents.length > 0
                    ? report.degradedComponents.map((c) => `${c.name}: ${c.status}`)
                    : ['All monitored components report operational status.'],
        }),
    );

    grid.appendChild(
        buildCheckCard({
            title: 'Active Incidents',
            badgeLabel: report.activeIncidentsCount === 0 ? 'NONE' : `${report.activeIncidentsCount} ACTIVE`,
            badgeVariant: report.activeIncidentsCount === 0 ? 'ok' : 'bad',
            primaryValue:
                report.activeIncidentsCount === 0
                    ? '0 ongoing incidents'
                    : `${report.activeIncidentsCount} ongoing incident(s)`,
            items:
                report.activeIncidents.length > 0
                    ? report.activeIncidents.map((inc) => `[${inc.impact.toUpperCase()}] ${inc.name} (${inc.status})`)
                    : ['No active incidents published on Statuspage v2 summary.'],
        }),
    );

    fragment.appendChild(grid);
    saasResultMount.replaceChildren(fragment);
    saasResultSection.hidden = false;
}

async function runSaasCheck(rawValue) {
    if (!statusSubmit || !saasResultSection) return;
    statusSubmit.disabled = true;
    statusSubmit.textContent = 'Checking Status...';
    setStatus(saasStatusMsg, 'Fetching Statuspage v2 summary JSON...', false);

    try {
        const report = await checkSaasStatus(rawValue);
        if (report.status !== 'ok') {
            saasResultSection.hidden = true;
            if (saasResultMount) saasResultMount.replaceChildren();
            setStatus(saasStatusMsg, report.errorMessage || 'Unable to check Statuspage.', true);
            return;
        }
        setStatus(saasStatusMsg, '');
        renderSaasReport(report);
    } catch (err) {
        saasResultSection.hidden = true;
        if (saasResultMount) saasResultMount.replaceChildren();
        const msg = err instanceof Error ? err.message : 'Unexpected Statuspage error.';
        setStatus(saasStatusMsg, `Status check failed: ${msg}`, true);
    } finally {
        statusSubmit.disabled = false;
        statusSubmit.textContent = 'Check Live Status';
    }
}

if (statusForm && statusInput) {
    statusForm.addEventListener('submit', (event) => {
        event.preventDefault();
        void runSaasCheck(statusInput.value);
    });
}

/* -------------------------------------------------------------------------- */
/* Tool #3: Live OSS Package CVE & Risk Checker                               */
/* -------------------------------------------------------------------------- */

const ossForm = document.getElementById('oss-form');
const ossInput = document.getElementById('oss-input');
const ossSubmit = document.getElementById('oss-submit');
const ossStatusMsg = document.getElementById('oss-status-msg');
const ossResultSection = document.getElementById('oss-result-section');
const ossResultMount = document.getElementById('oss-result-mount');

function getRiskGradeVariant(grade) {
    if (grade === 'LOW') return 'ok';
    if (grade === 'MEDIUM') return 'warn';
    return 'bad';
}

function renderOssReport(report) {
    if (!ossResultMount || !ossResultSection) return;
    const fragment = document.createDocumentFragment();

    const summaryCard = createEl('div', 'result-summary-card');
    const safetyScore = Math.max(0, 100 - report.riskScore);
    const dial = createEl('div', getScoreDialClass(safetyScore));
    dial.appendChild(createEl('span', 'score-number', String(report.riskScore)));
    dial.appendChild(createEl('span', 'score-den', 'risk / 100'));
    summaryCard.appendChild(dial);

    const meta = createEl('div', 'summary-meta');
    const row = createEl('div', 'summary-domain-row');
    row.appendChild(createEl('h2', 'summary-domain', `${report.packageName}@${report.version}`));
    row.appendChild(createStatusPill(`Risk: ${report.riskGrade}`, getRiskGradeVariant(report.riskGrade)));
    row.appendChild(createEl('span', 'pill pill-neutral', `CVEs: ${report.vulnerabilityCount}`));
    meta.appendChild(row);
    meta.appendChild(createEl('p', 'summary-hook', report.summaryText));
    const pkgLink = createSafeLink(report.npmUrl, 'actor-link', 'View on npm Registry \u2197');
    if (pkgLink) meta.appendChild(pkgLink);
    summaryCard.appendChild(meta);
    fragment.appendChild(summaryCard);

    const grid = createEl('div', 'checks-grid');

    grid.appendChild(
        buildCheckCard({
            title: 'CVE Advisories (Google OSV)',
            badgeLabel: report.vulnerabilityCount === 0 ? 'CLEAN' : `${report.vulnerabilityCount} CVE(S)`,
            badgeVariant: report.vulnerabilityCount === 0 ? 'ok' : 'bad',
            primaryValue: report.severitySummary,
            items:
                report.vulnerabilities.length > 0
                    ? report.vulnerabilities.map((v) => `[${v.severity}] ${v.id}: ${v.summary}`)
                    : ['Zero known vulnerabilities reported by Google OSV for this latest release.'],
        }),
    );

    grid.appendChild(
        buildCheckCard({
            title: 'License Compliance',
            badgeLabel: !report.license ? 'UNSPECIFIED' : report.isCopyleftLicense ? 'COPYLEFT' : 'PERMISSIVE',
            badgeVariant: !report.license || report.isCopyleftLicense ? 'warn' : 'ok',
            primaryValue: report.license || 'No license field',
            subText: report.isCopyleftLicense
                ? 'Copyleft license detected (GPL/AGPL/LGPL) — legal review recommended for commercial bundling.'
                : 'License metadata verified via npm Registry.',
        }),
    );

    grid.appendChild(
        buildCheckCard({
            title: 'Maintenance & Deprecation',
            badgeLabel: report.isDeprecated ? 'DEPRECATED' : 'ACTIVE',
            badgeVariant: report.isDeprecated ? 'bad' : 'ok',
            primaryValue: `Latest: v${report.version}`,
            subText: report.isDeprecated
                ? `Deprecation notice: ${report.deprecationMessage || 'Marked deprecated by maintainer.'}`
                : 'Package is active and not marked deprecated on npm.',
        }),
    );

    fragment.appendChild(grid);
    ossResultMount.replaceChildren(fragment);
    ossResultSection.hidden = false;
}

async function runOssCheck(rawPkg) {
    if (!ossSubmit || !ossResultSection) return;
    ossSubmit.disabled = true;
    ossSubmit.textContent = 'Scanning CVEs...';
    setStatus(ossStatusMsg, 'Querying npm Registry & Google OSV vulnerability database...', false);

    try {
        const report = await checkOssPackageRisk(rawPkg);
        if (report.status !== 'ok') {
            ossResultSection.hidden = true;
            if (ossResultMount) ossResultMount.replaceChildren();
            setStatus(ossStatusMsg, report.errorMessage || 'Unable to scan package.', true);
            return;
        }
        setStatus(ossStatusMsg, '');
        renderOssReport(report);
    } catch (err) {
        ossResultSection.hidden = true;
        if (ossResultMount) ossResultMount.replaceChildren();
        const msg = err instanceof Error ? err.message : 'Unexpected OSS scan error.';
        setStatus(ossStatusMsg, `OSS check failed: ${msg}`, true);
    } finally {
        ossSubmit.disabled = false;
        ossSubmit.textContent = 'Scan Package CVEs';
    }
}

if (ossForm && ossInput) {
    ossForm.addEventListener('submit', (event) => {
        event.preventDefault();
        void runOssCheck(ossInput.value);
    });
}

/* -------------------------------------------------------------------------- */
/* Tool #4: Live Hacker News Buying-Intent Finder                             */
/* -------------------------------------------------------------------------- */

const hnForm = document.getElementById('hn-form');
const hnInput = document.getElementById('hn-input');
const hnRange = document.getElementById('hn-range');
const hnSubmit = document.getElementById('hn-submit');
const hnStatusMsg = document.getElementById('hn-status-msg');
const hnResultSection = document.getElementById('hn-result-section');
const hnResultMount = document.getElementById('hn-result-mount');

function renderHnReport(report) {
    if (!hnResultMount || !hnResultSection) return;
    const fragment = document.createDocumentFragment();

    const summaryCard = createEl('div', 'result-summary-card');
    const dial = createEl('div', getScoreDialClass(Math.min(100, Math.round(report.avgIntentScore * 1.4))));
    dial.appendChild(createEl('span', 'score-number', String(report.totalHits)));
    dial.appendChild(createEl('span', 'score-den', 'signals'));
    summaryCard.appendChild(dial);

    const meta = createEl('div', 'summary-meta');
    const row = createEl('div', 'summary-domain-row');
    row.appendChild(createEl('h2', 'summary-domain', `"${report.query}" (${report.timeRange})`));
    row.appendChild(
        createStatusPill(
            `${report.highIntentCount} High-Intent`,
            report.highIntentCount > 0 ? 'ok' : 'neutral',
        ),
    );
    row.appendChild(createEl('span', 'pill pill-neutral', `Avg Intent: ${report.avgIntentScore}/100`));
    meta.appendChild(row);
    meta.appendChild(
        createEl(
            'p',
            'summary-hook',
            report.totalHits > 0
                ? `Found ${report.totalHits} Hacker News story/comment matches ranked by deterministic buying-intent score.`
                : `No Hacker News signals matched "${report.query}" in the last ${report.timeRange}. Try widening the time range to 30d.`,
        ),
    );
    summaryCard.appendChild(meta);
    fragment.appendChild(summaryCard);

    if (report.signals.length > 0) {
        const list = createEl('div', 'signal-list');
        for (const sig of report.signals) {
            const card = createEl('article', 'signal-card');

            const head = createEl('div', 'signal-head');
            head.appendChild(createEl('h3', 'signal-title', sig.title));
            head.appendChild(
                createStatusPill(
                    `Intent ${sig.intentScore}`,
                    sig.intentScore >= 50 ? 'ok' : sig.intentScore >= 30 ? 'warn' : 'neutral',
                ),
            );
            card.appendChild(head);

            if (sig.excerpt) {
                card.appendChild(createEl('p', 'signal-excerpt', sig.excerpt));
            }

            if (sig.intentTags.length > 0) {
                const tagRow = createEl('div', 'signal-tags');
                for (const tag of sig.intentTags) {
                    tagRow.appendChild(createEl('span', 'pill pill-low', tag));
                }
                card.appendChild(tagRow);
            }

            const footer = createEl('div', 'signal-footer');
            footer.appendChild(
                createEl('span', '', `${sig.itemType.toUpperCase()} by ${sig.author} • ${sig.points} pts`),
            );

            const links = createEl('div', 'signal-links');
            const hnLink = createSafeLink(sig.hnUrl, 'actor-link', 'HN Thread \u2197');
            if (hnLink) links.appendChild(hnLink);
            const extLink = createSafeLink(sig.externalUrl, 'actor-link', 'Source \u2197');
            if (extLink) links.appendChild(extLink);
            footer.appendChild(links);

            card.appendChild(footer);
            list.appendChild(card);
        }
        fragment.appendChild(list);
    }

    hnResultMount.replaceChildren(fragment);
    hnResultSection.hidden = false;
}

async function runHnSearch(rawQuery, rawRange) {
    if (!hnSubmit || !hnResultSection) return;
    hnSubmit.disabled = true;
    hnSubmit.textContent = 'Searching HN...';
    setStatus(hnStatusMsg, 'Querying Hacker News Algolia API...', false);

    try {
        const report = await searchHnBuyingIntent(rawQuery, rawRange);
        if (report.status !== 'ok') {
            hnResultSection.hidden = true;
            if (hnResultMount) hnResultMount.replaceChildren();
            setStatus(hnStatusMsg, report.errorMessage || 'Unable to search Hacker News.', true);
            return;
        }
        setStatus(hnStatusMsg, '');
        renderHnReport(report);
    } catch (err) {
        hnResultSection.hidden = true;
        if (hnResultMount) hnResultMount.replaceChildren();
        const msg = err instanceof Error ? err.message : 'Unexpected HN Algolia error.';
        setStatus(hnStatusMsg, `HN search failed: ${msg}`, true);
    } finally {
        hnSubmit.disabled = false;
        hnSubmit.textContent = 'Find Intent Signals';
    }
}

if (hnForm && hnInput && hnRange) {
    hnForm.addEventListener('submit', (event) => {
        event.preventDefault();
        void runHnSearch(hnInput.value, hnRange.value);
    });
}

/* -------------------------------------------------------------------------- */
/* Tool #5: Apple App Store Lookup                                            */
/* -------------------------------------------------------------------------- */

const appstoreForm = document.getElementById('appstore-form');
const appstoreInput = document.getElementById('appstore-input');
const appstoreCountry = document.getElementById('appstore-country');
const appstoreSubmit = document.getElementById('appstore-submit');
const appstoreStatusMsg = document.getElementById('appstore-status-msg');
const appstoreResultSection = document.getElementById('appstore-result-section');
const appstoreResultMount = document.getElementById('appstore-result-mount');

function renderAppStoreReport(report) {
    if (!appstoreResultMount || !appstoreResultSection) return;
    const fragment = document.createDocumentFragment();

    const ratedApps = report.apps.filter((a) => typeof a.rating === 'number');
    const avgRating =
        ratedApps.length > 0
            ? Math.round((ratedApps.reduce((sum, a) => sum + a.rating, 0) / ratedApps.length) * 100) / 100
            : null;

    const summaryCard = createEl('div', 'result-summary-card');
    const dial = createEl('div', getScoreDialClass(report.totalResults > 0 ? 85 : 40));
    dial.appendChild(createEl('span', 'score-number', String(report.totalResults)));
    dial.appendChild(createEl('span', 'score-den', 'apps'));
    summaryCard.appendChild(dial);

    const meta = createEl('div', 'summary-meta');
    const row = createEl('div', 'summary-domain-row');
    row.appendChild(createEl('h2', 'summary-domain', `"${report.query}" (${report.country.toUpperCase()})`));
    row.appendChild(
        createStatusPill(
            avgRating !== null ? `Avg Rating: ${avgRating}\u2605` : 'No Ratings',
            avgRating !== null && avgRating >= 4.0 ? 'ok' : 'neutral',
        ),
    );
    meta.appendChild(row);
    meta.appendChild(
        createEl(
            'p',
            'summary-hook',
            report.totalResults > 0
                ? `Found ${report.totalResults} iOS App Store listing(s) in the ${report.country.toUpperCase()} storefront.`
                : `No iOS apps matched "${report.query}" in ${report.country.toUpperCase()}.`,
        ),
    );
    summaryCard.appendChild(meta);
    fragment.appendChild(summaryCard);

    if (report.apps.length > 0) {
        const list = createEl('div', 'signal-list');
        for (const app of report.apps) {
            const card = createEl('article', 'signal-card');

            const head = createEl('div', 'media-card-head');
            const thumb = createSafeImage(app.iconUrl, 'media-thumb', `${app.appName} icon`);
            if (thumb) head.appendChild(thumb);

            const headMeta = createEl('div', 'media-head-meta');
            const titleRow = createEl('div', 'signal-head');
            titleRow.appendChild(createEl('h3', 'signal-title', app.appName));
            titleRow.appendChild(
                createStatusPill(
                    app.rating !== null ? `${app.rating}\u2605 (${app.ratingCount.toLocaleString('en-US')})` : 'Unrated',
                    app.rating !== null && app.rating >= 4.2 ? 'ok' : app.rating !== null && app.rating >= 3.5 ? 'warn' : 'neutral',
                ),
            );
            headMeta.appendChild(titleRow);
            headMeta.appendChild(createEl('p', 'signal-excerpt', `${app.developer} \u2022 ${app.primaryGenre}`));
            head.appendChild(headMeta);
            card.appendChild(head);

            const tags = createEl('div', 'signal-tags');
            tags.appendChild(createEl('span', 'pill pill-neutral', `Price: ${app.priceFormatted}`));
            tags.appendChild(createEl('span', 'pill pill-neutral', `v${app.version}`));
            tags.appendChild(createEl('span', 'pill pill-neutral', `ID: ${app.appId}`));
            card.appendChild(tags);

            const footer = createEl('div', 'signal-footer');
            footer.appendChild(createEl('span', '', `Storefront: ${report.country.toUpperCase()}`));
            const links = createEl('div', 'signal-links');
            const storeLink = createSafeLink(app.storeUrl, 'actor-link', 'App Store \u2197');
            if (storeLink) links.appendChild(storeLink);
            footer.appendChild(links);
            card.appendChild(footer);

            list.appendChild(card);
        }
        fragment.appendChild(list);
    }

    appstoreResultMount.replaceChildren(fragment);
    appstoreResultSection.hidden = false;
}

async function runAppStoreSearch(rawQuery, rawCountry) {
    if (!appstoreSubmit || !appstoreResultSection) return;
    appstoreSubmit.disabled = true;
    appstoreSubmit.textContent = 'Searching Store...';
    setStatus(appstoreStatusMsg, 'Querying Apple iTunes Search API (App Store)...', false);

    try {
        const report = await searchAppleAppStore(rawQuery, rawCountry);
        if (report.status !== 'ok') {
            appstoreResultSection.hidden = true;
            if (appstoreResultMount) appstoreResultMount.replaceChildren();
            setStatus(appstoreStatusMsg, report.errorMessage || 'Unable to search App Store.', true);
            return;
        }
        setStatus(appstoreStatusMsg, '');
        renderAppStoreReport(report);
    } catch (err) {
        appstoreResultSection.hidden = true;
        if (appstoreResultMount) appstoreResultMount.replaceChildren();
        const msg = err instanceof Error ? err.message : 'Unexpected App Store error.';
        setStatus(appstoreStatusMsg, `App Store search failed: ${msg}`, true);
    } finally {
        appstoreSubmit.disabled = false;
        appstoreSubmit.textContent = 'Search App Store';
    }
}

if (appstoreForm && appstoreInput && appstoreCountry) {
    appstoreForm.addEventListener('submit', (event) => {
        event.preventDefault();
        void runAppStoreSearch(appstoreInput.value, appstoreCountry.value);
    });
}

/* -------------------------------------------------------------------------- */
/* Tool #6: Apple Podcast Finder                                              */
/* -------------------------------------------------------------------------- */

const podcastForm = document.getElementById('podcast-form');
const podcastInput = document.getElementById('podcast-input');
const podcastCountry = document.getElementById('podcast-country');
const podcastSubmit = document.getElementById('podcast-submit');
const podcastStatusMsg = document.getElementById('podcast-status-msg');
const podcastResultSection = document.getElementById('podcast-result-section');
const podcastResultMount = document.getElementById('podcast-result-mount');

function renderPodcastReport(report) {
    if (!podcastResultMount || !podcastResultSection) return;
    const fragment = document.createDocumentFragment();

    const feedCount = report.podcasts.filter((p) => Boolean(p.feedUrl)).length;

    const summaryCard = createEl('div', 'result-summary-card');
    const dial = createEl('div', getScoreDialClass(report.totalResults > 0 ? 85 : 40));
    dial.appendChild(createEl('span', 'score-number', String(report.totalResults)));
    dial.appendChild(createEl('span', 'score-den', 'shows'));
    summaryCard.appendChild(dial);

    const meta = createEl('div', 'summary-meta');
    const row = createEl('div', 'summary-domain-row');
    row.appendChild(createEl('h2', 'summary-domain', `"${report.query}" (${report.country.toUpperCase()})`));
    row.appendChild(createStatusPill(`${feedCount} RSS Feeds`, feedCount > 0 ? 'ok' : 'neutral'));
    meta.appendChild(row);
    meta.appendChild(
        createEl(
            'p',
            'summary-hook',
            report.totalResults > 0
                ? `Found ${report.totalResults} podcast show(s) with ${feedCount} direct RSS feed URL(s) ready for host outreach.`
                : `No podcasts matched "${report.query}" in ${report.country.toUpperCase()}.`,
        ),
    );
    summaryCard.appendChild(meta);
    fragment.appendChild(summaryCard);

    if (report.podcasts.length > 0) {
        const list = createEl('div', 'signal-list');
        for (const show of report.podcasts) {
            const card = createEl('article', 'signal-card');

            const head = createEl('div', 'media-card-head');
            const thumb = createSafeImage(show.artworkUrl, 'media-thumb', `${show.podcastName} artwork`);
            if (thumb) head.appendChild(thumb);

            const headMeta = createEl('div', 'media-head-meta');
            const titleRow = createEl('div', 'signal-head');
            titleRow.appendChild(createEl('h3', 'signal-title', show.podcastName));
            titleRow.appendChild(
                createStatusPill(`${show.trackCount} eps`, show.trackCount >= 20 ? 'ok' : 'neutral'),
            );
            headMeta.appendChild(titleRow);
            headMeta.appendChild(createEl('p', 'signal-excerpt', `Host: ${show.artistName} \u2022 ${show.primaryGenre}`));
            head.appendChild(headMeta);
            card.appendChild(head);

            const footer = createEl('div', 'signal-footer');
            const released = show.releaseDate ? `Updated ${show.releaseDate.slice(0, 10)}` : `ID: ${show.collectionId}`;
            footer.appendChild(createEl('span', '', released));

            const links = createEl('div', 'signal-links');
            const rssLink = createSafeLink(show.feedUrl, 'actor-link', 'RSS Feed \u2197');
            if (rssLink) links.appendChild(rssLink);
            const itunesLink = createSafeLink(show.itunesUrl, 'actor-link', 'Apple Podcasts \u2197');
            if (itunesLink) links.appendChild(itunesLink);
            footer.appendChild(links);

            card.appendChild(footer);
            list.appendChild(card);
        }
        fragment.appendChild(list);
    }

    podcastResultMount.replaceChildren(fragment);
    podcastResultSection.hidden = false;
}

async function runPodcastSearch(rawQuery, rawCountry) {
    if (!podcastSubmit || !podcastResultSection) return;
    podcastSubmit.disabled = true;
    podcastSubmit.textContent = 'Finding Shows...';
    setStatus(podcastStatusMsg, 'Querying Apple Podcasts directory...', false);

    try {
        const report = await searchApplePodcasts(rawQuery, rawCountry);
        if (report.status !== 'ok') {
            podcastResultSection.hidden = true;
            if (podcastResultMount) podcastResultMount.replaceChildren();
            setStatus(podcastStatusMsg, report.errorMessage || 'Unable to search Podcasts.', true);
            return;
        }
        setStatus(podcastStatusMsg, '');
        renderPodcastReport(report);
    } catch (err) {
        podcastResultSection.hidden = true;
        if (podcastResultMount) podcastResultMount.replaceChildren();
        const msg = err instanceof Error ? err.message : 'Unexpected Podcast Search error.';
        setStatus(podcastStatusMsg, `Podcast search failed: ${msg}`, true);
    } finally {
        podcastSubmit.disabled = false;
        podcastSubmit.textContent = 'Find Podcasts';
    }
}

if (podcastForm && podcastInput && podcastCountry) {
    podcastForm.addEventListener('submit', (event) => {
        event.preventDefault();
        void runPodcastSearch(podcastInput.value, podcastCountry.value);
    });
}

/* -------------------------------------------------------------------------- */
/* Sample Chips & 15-Actor Catalog Filter                                     */
/* -------------------------------------------------------------------------- */

const sampleChips = document.querySelectorAll('.sample-chip');
for (const chip of sampleChips) {
    chip.addEventListener('click', () => {
        const tool = chip.getAttribute('data-tool');
        const value = chip.getAttribute('data-value') || '';
        if (!value) return;

        if (tool === 'email' && emailInput) {
            activateTab('email');
            emailInput.value = value;
            void runEmailAudit(value);
        } else if (tool === 'status' && statusInput) {
            activateTab('status');
            statusInput.value = value;
            void runSaasCheck(value);
        } else if (tool === 'oss' && ossInput) {
            activateTab('oss');
            ossInput.value = value;
            void runOssCheck(value);
        } else if (tool === 'hn' && hnInput && hnRange) {
            activateTab('hn');
            hnInput.value = value;
            void runHnSearch(value, hnRange.value);
        } else if (tool === 'appstore' && appstoreInput && appstoreCountry) {
            activateTab('appstore');
            appstoreInput.value = value;
            void runAppStoreSearch(value, appstoreCountry.value);
        } else if (tool === 'podcast' && podcastInput && podcastCountry) {
            activateTab('podcast');
            podcastInput.value = value;
            void runPodcastSearch(value, podcastCountry.value);
        }
    });
}

const filterBtns = document.querySelectorAll('.filter-btn');
const actorCards = document.querySelectorAll('.actor-card');
for (const btn of filterBtns) {
    btn.addEventListener('click', () => {
        const filter = btn.getAttribute('data-filter') || 'all';
        for (const other of filterBtns) {
            other.classList.toggle('is-active', other === btn);
        }
        for (const card of actorCards) {
            const cat = card.getAttribute('data-category');
            card.hidden = filter !== 'all' && cat !== filter;
        }
    });
}
