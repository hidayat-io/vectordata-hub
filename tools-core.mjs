/**
 * VectorData Studio — Pure Client-Side B2B Micro-Tools Core
 * Tools:
 *   #2 SaaS Outage & Status Checker (Statuspage v2 API)
 *   #3 OSS Package CVE & Risk Checker (npm Registry + Google OSV)
 *   #4 Hacker News Buying-Intent Finder (HN Algolia API)
 *   #5 Apple App Store Lookup (iTunes Search API)
 *   #6 Apple Podcast Directory Finder (iTunes Search API)
 *
 * Zero dependencies, zero hardcoded tokens, AbortController timeouts, ESM compatible.
 */

export const SAAS_STATUS_PRESETS = Object.freeze({
    github: 'https://www.githubstatus.com',
    cloudflare: 'https://www.cloudflarestatus.com',
    openai: 'https://status.openai.com',
    anthropic: 'https://status.anthropic.com',
    vercel: 'https://www.vercel-status.com',
    supabase: 'https://status.supabase.com',
    shopify: 'https://www.shopifystatus.com',
    discord: 'https://discordstatus.com',
    npm: 'https://status.npmjs.org',
});

export const TIME_RANGE_SECONDS = Object.freeze({
    '24h': 86400,
    '7d': 7 * 86400,
    '30d': 30 * 86400,
});

const HN_INTENT_RULES = Object.freeze([
    {
        tag: 'Ask HN',
        weight: 22,
        pattern: /\bask\s+hn\b/i,
    },
    {
        tag: 'alternative to',
        weight: 30,
        pattern: /\b(alternatives?\s+to|replace\s+with|migrating\s+(from|away))\b/i,
    },
    {
        tag: 'looking for',
        weight: 26,
        pattern: /\b(looking\s+for|searching\s+for|anyone\s+know\s+of)\b/i,
    },
    {
        tag: 'recommend',
        weight: 22,
        pattern: /\b(recommend(ation)?s?|what\s+do\s+you\s+use|best\s+(tool|service|app|software))\b/i,
    },
    {
        tag: 'switched from',
        weight: 28,
        pattern: /\b(switch(ed|ing)?\s+(from|away\s+from|to)|moved\s+off|ditched)\b/i,
    },
    {
        tag: 'pricing',
        weight: 24,
        pattern: /\b(pricing|price\s+hike|too\s+expensive|overpriced|would\s+pay|happy\s+to\s+pay|per\s+month|\/mo\b|enterprise\s+plan)\b/i,
    },
]);

/**
 * Validate external URL and restrict strictly to http/https schemes.
 * Returns null for javascript:, data:, relative paths, or invalid URLs.
 * @param {unknown} rawUrl
 * @returns {string | null}
 */
export function sanitizeHttpUrl(rawUrl) {
    if (typeof rawUrl !== 'string') return null;
    const trimmed = rawUrl.trim();
    if (!trimmed) return null;
    try {
        const parsed = new URL(trimmed);
        if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
            return null;
        }
        return parsed.toString();
    } catch {
        return null;
    }
}

/**
 * Fetch JSON with strict AbortController timeout cleared in finally {}.
 * @param {string} url
 * @param {{ method?: string, headers?: Record<string, string>, body?: string, timeoutMs?: number, fetchImpl?: typeof fetch }} [options]
 */
export async function fetchJsonWithTimeout(url, options = {}) {
    const timeoutMs = Number.isFinite(options.timeoutMs)
        ? Math.max(1000, Math.min(25000, options.timeoutMs))
        : 10000;
    const fetchImpl = options.fetchImpl || globalThis.fetch;
    if (typeof fetchImpl !== 'function') {
        throw new Error('Fetch API is unavailable in this environment.');
    }

    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);

    try {
        const response = await fetchImpl(url, {
            method: options.method || 'GET',
            headers: options.headers || { Accept: 'application/json' },
            body: options.body,
            signal: controller.signal,
        });

        const text = await response.text();
        let data = null;
        if (text) {
            try {
                data = JSON.parse(text);
            } catch {
                data = null;
            }
        }

        return {
            ok: response.ok,
            status: response.status,
            data,
        };
    } finally {
        clearTimeout(timer);
    }
}

/* -------------------------------------------------------------------------- */
/* Tool #2: Live SaaS Outage & Status Checker                                 */
/* -------------------------------------------------------------------------- */

/**
 * Normalize preset key or custom HTTPS Statuspage base URL.
 * Rejects non-HTTPS schemes, localhost, IP literals, and malformed inputs.
 * @param {unknown} rawInput
 * @returns {{ valid: boolean, serviceKey: string, baseUrl: string, error: string | null }}
 */
export function normalizeStatusBaseUrl(rawInput) {
    if (typeof rawInput !== 'string') {
        return { valid: false, serviceKey: '', baseUrl: '', error: 'Enter a preset name (e.g. github) or an HTTPS Statuspage URL.' };
    }
    const trimmed = rawInput.trim();
    if (!trimmed || /[\u0000-\u001f\u007f\s]/.test(trimmed)) {
        return { valid: false, serviceKey: '', baseUrl: '', error: 'Enter a valid preset key or HTTPS Statuspage URL without spaces.' };
    }

    const lower = trimmed.toLowerCase();
    if (Object.prototype.hasOwnProperty.call(SAAS_STATUS_PRESETS, lower)) {
        return {
            valid: true,
            serviceKey: lower,
            baseUrl: SAAS_STATUS_PRESETS[lower],
            error: null,
        };
    }

    if (/^[a-z][a-z0-9+.-]*:/i.test(trimmed) && !/^https:\/\//i.test(trimmed)) {
        return {
            valid: false,
            serviceKey: '',
            baseUrl: '',
            error: 'Only HTTPS Statuspage URLs are allowed (e.g. https://status.stripe.com).',
        };
    }

    const withProto = /^https:\/\//i.test(trimmed) ? trimmed : `https://${trimmed}`;
    let parsed;
    try {
        parsed = new URL(withProto);
    } catch {
        return { valid: false, serviceKey: '', baseUrl: '', error: 'Invalid Statuspage URL format.' };
    }

    const host = parsed.hostname.toLowerCase();
    if (
        !host ||
        !host.includes('.') ||
        host === 'localhost' ||
        /^\d{1,3}(\.\d{1,3}){3}$/.test(host)
    ) {
        return { valid: false, serviceKey: '', baseUrl: '', error: 'Enter a valid public HTTPS Statuspage domain.' };
    }

    return {
        valid: true,
        serviceKey: host.replace(/^www\./, ''),
        baseUrl: parsed.origin,
        error: null,
    };
}

function isPlainObject(val) {
    return Boolean(val) && typeof val === 'object' && !Array.isArray(val);
}

/**
 * Parse and validate Statuspage `/api/v2/summary.json` payload.
 */
export function parseStatusSummary(serviceKey, baseUrl, raw) {
    if (
        !isPlainObject(raw) ||
        !isPlainObject(raw.status) ||
        !isPlainObject(raw.page) ||
        typeof raw.status.indicator !== 'string'
    ) {
        return {
            status: 'error',
            errorMessage: 'Response is not a valid Statuspage v2 summary JSON (missing status/page objects).',
        };
    }

    const validIndicators = new Set(['none', 'minor', 'major', 'critical']);
    const rawIndicator = raw.status.indicator.toLowerCase().trim();
    const indicator = validIndicators.has(rawIndicator) ? rawIndicator : 'minor';
    const statusDescription =
        typeof raw.status.description === 'string' && raw.status.description.trim()
            ? raw.status.description.trim()
            : 'Status available';

    const serviceName =
        typeof raw.page.name === 'string' && raw.page.name.trim()
            ? raw.page.name.trim()
            : serviceKey;

    const statusUrl = sanitizeHttpUrl(raw.page.url) || baseUrl;

    const rawComponents = Array.isArray(raw.components) ? raw.components : [];
    const leafComponents = rawComponents.filter((c) => isPlainObject(c) && !c.group);
    const degradedComponents = leafComponents
        .filter((c) => String(c.status || 'operational').toLowerCase() !== 'operational')
        .map((c) => ({
            name: String(c.name || 'Component'),
            status: String(c.status || 'degraded'),
        }))
        .slice(0, 25);

    const rawIncidents = Array.isArray(raw.incidents) ? raw.incidents : [];
    const activeIncidents = rawIncidents
        .filter((inc) => isPlainObject(inc))
        .map((inc) => ({
            id: String(inc.id || ''),
            name: String(inc.name || 'Active Incident'),
            status: String(inc.status || 'investigating'),
            impact: String(inc.impact || 'none'),
            createdAt: String(inc.created_at || ''),
            shortlink: sanitizeHttpUrl(inc.shortlink),
        }))
        .slice(0, 15);

    const isDegraded =
        indicator !== 'none' || degradedComponents.length > 0 || activeIncidents.length > 0;

    let score = 100;
    if (indicator === 'minor') score -= 18;
    else if (indicator === 'major') score -= 40;
    else if (indicator === 'critical') score -= 65;
    score -= Math.min(20, degradedComponents.length * 4);
    score -= Math.min(20, activeIncidents.length * 10);
    const reliabilityScore = Math.max(0, Math.min(100, score));

    const summaryText = isDegraded
        ? `${serviceName} is experiencing ${indicator.toUpperCase()} impact (${statusDescription}): ${activeIncidents.length} active incident(s), ${degradedComponents.length} degraded component(s).`
        : `${serviceName} is fully operational (${reliabilityScore}/100 health score across ${leafComponents.length} component(s)).`;

    return {
        status: 'ok',
        errorMessage: null,
        serviceKey,
        serviceName,
        statusUrl,
        indicator,
        statusDescription,
        isDegraded,
        totalComponents: leafComponents.length,
        degradedComponentsCount: degradedComponents.length,
        degradedComponents,
        activeIncidentsCount: activeIncidents.length,
        activeIncidents,
        reliabilityScore,
        summaryText,
        checkedAt: new Date().toISOString(),
        ctaUrl: 'https://apify.com/vectordata-studio/saas-status-outage-radar',
    };
}

/**
 * Fetch live Statuspage summary for a preset key or HTTPS Statuspage URL.
 */
export async function checkSaasStatus(rawInput, options = {}) {
    const normalized = normalizeStatusBaseUrl(rawInput);
    if (!normalized.valid) {
        return {
            status: 'error',
            errorMessage: normalized.error,
            serviceKey: '',
            serviceName: '',
            statusUrl: '',
            indicator: 'none',
            statusDescription: '',
            isDegraded: false,
            totalComponents: 0,
            degradedComponentsCount: 0,
            degradedComponents: [],
            activeIncidentsCount: 0,
            activeIncidents: [],
            reliabilityScore: 0,
            summaryText: '',
            checkedAt: new Date().toISOString(),
            ctaUrl: 'https://apify.com/vectordata-studio/saas-status-outage-radar',
        };
    }

    const endpoint = `${normalized.baseUrl}/api/v2/summary.json`;
    try {
        const res = await fetchJsonWithTimeout(endpoint, {
            timeoutMs: options.timeoutMs,
            fetchImpl: options.fetchImpl,
        });

        if (!res.ok) {
            return {
                status: 'error',
                errorMessage: `Statuspage endpoint returned HTTP ${res.status}.`,
                serviceKey: normalized.serviceKey,
                serviceName: normalized.serviceKey,
                statusUrl: normalized.baseUrl,
                indicator: 'none',
                statusDescription: '',
                isDegraded: false,
                totalComponents: 0,
                degradedComponentsCount: 0,
                degradedComponents: [],
                activeIncidentsCount: 0,
                activeIncidents: [],
                reliabilityScore: 0,
                summaryText: '',
                checkedAt: new Date().toISOString(),
                ctaUrl: 'https://apify.com/vectordata-studio/saas-status-outage-radar',
            };
        }

        const parsed = parseStatusSummary(normalized.serviceKey, normalized.baseUrl, res.data);
        if (parsed.status !== 'ok') {
            return {
                status: 'error',
                errorMessage: parsed.errorMessage,
                serviceKey: normalized.serviceKey,
                serviceName: normalized.serviceKey,
                statusUrl: normalized.baseUrl,
                indicator: 'none',
                statusDescription: '',
                isDegraded: false,
                totalComponents: 0,
                degradedComponentsCount: 0,
                degradedComponents: [],
                activeIncidentsCount: 0,
                activeIncidents: [],
                reliabilityScore: 0,
                summaryText: '',
                checkedAt: new Date().toISOString(),
                ctaUrl: 'https://apify.com/vectordata-studio/saas-status-outage-radar',
            };
        }
        return parsed;
    } catch (err) {
        const msg = err && err.name === 'AbortError' ? 'Statuspage request timed out.' : (err instanceof Error ? err.message : 'Network error');
        return {
            status: 'error',
            errorMessage: `Unable to reach Statuspage API: ${msg}`,
            serviceKey: normalized.serviceKey,
            serviceName: normalized.serviceKey,
            statusUrl: normalized.baseUrl,
            indicator: 'none',
            statusDescription: '',
            isDegraded: false,
            totalComponents: 0,
            degradedComponentsCount: 0,
            degradedComponents: [],
            activeIncidentsCount: 0,
            activeIncidents: [],
            reliabilityScore: 0,
            summaryText: '',
            checkedAt: new Date().toISOString(),
            ctaUrl: 'https://apify.com/vectordata-studio/saas-status-outage-radar',
        };
    }
}

/* -------------------------------------------------------------------------- */
/* Tool #3: Live OSS Package CVE & Risk Checker                               */
/* -------------------------------------------------------------------------- */

/**
 * Validate and normalize an npm package name (supports scoped @scope/pkg).
 * Rejects uppercase, spaces, control chars, `..`, and invalid npm syntax.
 * @param {unknown} raw
 * @returns {{ valid: boolean, packageName: string, error: string | null }}
 */
export function normalizeNpmPackageName(raw) {
    if (typeof raw !== 'string') {
        return { valid: false, packageName: '', error: 'Enter a valid lowercase npm package name (e.g. lodash or @babel/core).' };
    }
    const trimmed = raw.trim();
    if (!trimmed || trimmed.length > 214) {
        return { valid: false, packageName: '', error: 'Package name must be 1–214 characters.' };
    }
    if (/[\u0000-\u001f\u007f\s]/.test(trimmed)) {
        return { valid: false, packageName: '', error: 'Package name cannot contain spaces or control characters.' };
    }
    if (trimmed.includes('..') || trimmed.includes('\\')) {
        return { valid: false, packageName: '', error: 'Package name contains invalid path characters.' };
    }
    if (/[A-Z]/.test(trimmed)) {
        return { valid: false, packageName: '', error: 'npm package names must be lowercase.' };
    }

    const unscopedRegex = /^[a-z0-9-~][a-z0-9-._~]*$/;
    const scopedRegex = /^@[a-z0-9-~][a-z0-9-._~]*\/[a-z0-9-~][a-z0-9-._~]*$/;

    if (!unscopedRegex.test(trimmed) && !scopedRegex.test(trimmed)) {
        return { valid: false, packageName: '', error: 'Invalid npm package name syntax (examples: express, @vercel/analytics).' };
    }

    return { valid: true, packageName: trimmed, error: null };
}

function extractNpmLicense(pkgJson) {
    if (!isPlainObject(pkgJson)) return null;
    if (typeof pkgJson.license === 'string' && pkgJson.license.trim()) {
        return pkgJson.license.trim();
    }
    if (isPlainObject(pkgJson.license) && typeof pkgJson.license.type === 'string') {
        return pkgJson.license.type.trim();
    }
    if (Array.isArray(pkgJson.licenses) && pkgJson.licenses.length > 0) {
        const first = pkgJson.licenses[0];
        if (isPlainObject(first) && typeof first.type === 'string') return first.type.trim();
    }
    return null;
}

function classifyOsvSeverity(vuln) {
    const dbSev = vuln?.database_specific?.severity;
    if (typeof dbSev === 'string') {
        const upper = dbSev.trim().toUpperCase();
        if (upper === 'CRITICAL') return 'CRITICAL';
        if (upper === 'HIGH') return 'HIGH';
        if (upper === 'MODERATE' || upper === 'MEDIUM') return 'MEDIUM';
        if (upper === 'LOW') return 'LOW';
    }
    if (Array.isArray(vuln?.severity) && vuln.severity.length > 0) {
        const scoreStr = String(vuln.severity[0]?.score || '');
        const numeric = Number(scoreStr);
        if (Number.isFinite(numeric)) {
            if (numeric >= 9.0) return 'CRITICAL';
            if (numeric >= 7.0) return 'HIGH';
            if (numeric >= 4.0) return 'MEDIUM';
            return 'LOW';
        }
    }
    return 'UNKNOWN';
}

/**
 * Audit an npm package via npm Registry `/latest` + Google OSV `/v1/query`.
 */
export async function checkOssPackageRisk(rawPkg, options = {}) {
    const normalized = normalizeNpmPackageName(rawPkg);
    const ctaUrl = 'https://apify.com/vectordata-studio/oss-package-risk-auditor';

    if (!normalized.valid) {
        return {
            status: 'error',
            errorMessage: normalized.error,
            packageName: '',
            version: null,
            license: null,
            isCopyleftLicense: false,
            isDeprecated: false,
            deprecationMessage: null,
            vulnerabilityCount: 0,
            vulnerabilities: [],
            severityCounts: { critical: 0, high: 0, medium: 0, low: 0, unknown: 0 },
            severitySummary: 'None',
            riskGrade: 'HIGH',
            riskScore: 0,
            npmUrl: null,
            summaryText: '',
            auditedAt: new Date().toISOString(),
            ctaUrl,
        };
    }

    const pkgName = normalized.packageName;
    const registryUrl = `https://registry.npmjs.org/${encodeURIComponent(pkgName)}/latest`;

    try {
        const npmRes = await fetchJsonWithTimeout(registryUrl, {
            timeoutMs: options.timeoutMs,
            fetchImpl: options.fetchImpl,
        });

        if (npmRes.status === 404) {
            return {
                status: 'error',
                errorMessage: `Package "${pkgName}" was not found on npm registry.`,
                packageName: pkgName,
                version: null,
                license: null,
                isCopyleftLicense: false,
                isDeprecated: false,
                deprecationMessage: null,
                vulnerabilityCount: 0,
                vulnerabilities: [],
                severityCounts: { critical: 0, high: 0, medium: 0, low: 0, unknown: 0 },
                severitySummary: 'None',
                riskGrade: 'HIGH',
                riskScore: 0,
                npmUrl: null,
                summaryText: '',
                auditedAt: new Date().toISOString(),
                ctaUrl,
            };
        }

        if (!npmRes.ok || !isPlainObject(npmRes.data) || typeof npmRes.data.version !== 'string') {
            return {
                status: 'error',
                errorMessage: `npm registry returned unexpected response (HTTP ${npmRes.status}).`,
                packageName: pkgName,
                version: null,
                license: null,
                isCopyleftLicense: false,
                isDeprecated: false,
                deprecationMessage: null,
                vulnerabilityCount: 0,
                vulnerabilities: [],
                severityCounts: { critical: 0, high: 0, medium: 0, low: 0, unknown: 0 },
                severitySummary: 'None',
                riskGrade: 'HIGH',
                riskScore: 0,
                npmUrl: null,
                summaryText: '',
                auditedAt: new Date().toISOString(),
                ctaUrl,
            };
        }

        const version = npmRes.data.version.trim();
        const license = extractNpmLicense(npmRes.data);
        const isCopyleftLicense = Boolean(license && /\b(AGPL|GPL|LGPL|SSPL|EUPL|CC-BY-SA)\b/i.test(license));
        const deprecationMessage =
            typeof npmRes.data.deprecated === 'string' && npmRes.data.deprecated.trim()
                ? npmRes.data.deprecated.trim()
                : null;
        const isDeprecated = Boolean(deprecationMessage || npmRes.data.deprecated === true);

        const osvRes = await fetchJsonWithTimeout('https://api.osv.dev/v1/query', {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json',
                Accept: 'application/json',
            },
            body: JSON.stringify({
                package: { name: pkgName, ecosystem: 'npm' },
                version,
            }),
            timeoutMs: options.timeoutMs,
            fetchImpl: options.fetchImpl,
        });

        if (!osvRes.ok || !isPlainObject(osvRes.data)) {
            return {
                status: 'error',
                errorMessage: `Google OSV API returned HTTP ${osvRes.status}.`,
                packageName: pkgName,
                version,
                license,
                isCopyleftLicense,
                isDeprecated,
                deprecationMessage,
                vulnerabilityCount: 0,
                vulnerabilities: [],
                severityCounts: { critical: 0, high: 0, medium: 0, low: 0, unknown: 0 },
                severitySummary: 'Unavailable',
                riskGrade: 'HIGH',
                riskScore: 0,
                npmUrl: `https://www.npmjs.com/package/${pkgName}`,
                summaryText: '',
                auditedAt: new Date().toISOString(),
                ctaUrl,
            };
        }

        const rawVulns = Array.isArray(osvRes.data.vulns) ? osvRes.data.vulns : [];
        const severityCounts = { critical: 0, high: 0, medium: 0, low: 0, unknown: 0 };

        const vulnerabilities = rawVulns.filter((v) => isPlainObject(v)).map((v) => {
            const sev = classifyOsvSeverity(v);
            severityCounts[sev.toLowerCase()] += 1;
            return {
                id: String(v.id || 'UNKNOWN'),
                summary: typeof v.summary === 'string' && v.summary.trim() ? v.summary.trim() : 'Security advisory',
                severity: sev,
                aliases: Array.isArray(v.aliases) ? v.aliases.map(String).slice(0, 4) : [],
            };
        });

        const vulnerabilityCount = vulnerabilities.length;
        const sevParts = [];
        if (severityCounts.critical > 0) sevParts.push(`${severityCounts.critical} Critical`);
        if (severityCounts.high > 0) sevParts.push(`${severityCounts.high} High`);
        if (severityCounts.medium > 0) sevParts.push(`${severityCounts.medium} Medium`);
        if (severityCounts.low > 0) sevParts.push(`${severityCounts.low} Low`);
        if (severityCounts.unknown > 0) sevParts.push(`${severityCounts.unknown} Unclassified`);
        const severitySummary = sevParts.length > 0 ? sevParts.join(', ') : '0 Known CVEs';

        let riskScore = 0;
        if (vulnerabilityCount > 0) {
            riskScore += Math.min(65, 20 + severityCounts.critical * 25 + severityCounts.high * 15 + severityCounts.medium * 8 + severityCounts.low * 4 + severityCounts.unknown * 8);
        }
        if (isDeprecated) riskScore += 35;
        if (!license || /unknown/i.test(license)) riskScore += 12;
        else if (isCopyleftLicense) riskScore += 18;
        riskScore = Math.min(100, riskScore);

        let riskGrade = 'LOW';
        if (severityCounts.critical > 0 || vulnerabilityCount >= 3 || isDeprecated || riskScore >= 70) {
            riskGrade = 'CRITICAL';
        } else if (severityCounts.high > 0 || vulnerabilityCount >= 1 || riskScore >= 40) {
            riskGrade = 'HIGH';
        } else if (riskScore >= 15) {
            riskGrade = 'MEDIUM';
        }

        const summaryText = `${pkgName}@${version} — Risk: ${riskGrade} (${riskScore}/100) | CVEs: ${vulnerabilityCount} (${severitySummary}) | License: ${license || 'Unspecified'}${isDeprecated ? ' | DEPRECATED' : ''}`;

        return {
            status: 'ok',
            errorMessage: null,
            packageName: pkgName,
            version,
            license,
            isCopyleftLicense,
            isDeprecated,
            deprecationMessage,
            vulnerabilityCount,
            vulnerabilities: vulnerabilities.slice(0, 15),
            severityCounts,
            severitySummary,
            riskGrade,
            riskScore,
            npmUrl: `https://www.npmjs.com/package/${pkgName}`,
            summaryText,
            auditedAt: new Date().toISOString(),
            ctaUrl,
        };
    } catch (err) {
        const msg = err && err.name === 'AbortError' ? 'Package risk lookup timed out.' : (err instanceof Error ? err.message : 'Network error');
        return {
            status: 'error',
            errorMessage: `OSS risk check failed: ${msg}`,
            packageName: pkgName,
            version: null,
            license: null,
            isCopyleftLicense: false,
            isDeprecated: false,
            deprecationMessage: null,
            vulnerabilityCount: 0,
            vulnerabilities: [],
            severityCounts: { critical: 0, high: 0, medium: 0, low: 0, unknown: 0 },
            severitySummary: 'None',
            riskGrade: 'HIGH',
            riskScore: 0,
            npmUrl: null,
            summaryText: '',
            auditedAt: new Date().toISOString(),
            ctaUrl,
        };
    }
}

/* -------------------------------------------------------------------------- */
/* Tool #4: Live Hacker News Buying-Intent Finder                             */
/* -------------------------------------------------------------------------- */

function stripHtmlEntities(raw) {
    return String(raw || '')
        .replace(/<p>/gi, ' ')
        .replace(/<[^>]+>/g, ' ')
        .replace(/&#x27;/gi, "'")
        .replace(/&#x2F;/gi, '/')
        .replace(/&quot;/gi, '"')
        .replace(/&amp;/gi, '&')
        .replace(/&lt;/gi, '<')
        .replace(/&gt;/gi, '>')
        .replace(/\s+/g, ' ')
        .trim();
}

/**
 * Validate HN query (2..80 chars) and time range ('24h' | '7d' | '30d').
 */
export function validateHnSearchInput(rawQuery, rawTimeRange = '7d') {
    if (typeof rawQuery !== 'string') {
        return { valid: false, query: '', timeRange: '7d', error: 'Enter a search keyword (2–80 characters).' };
    }
    const query = rawQuery.trim();
    if (query.length < 2 || query.length > 80) {
        return { valid: false, query: '', timeRange: '7d', error: 'Search query must be between 2 and 80 characters.' };
    }
    if (/[\u0000-\u001f\u007f]/.test(query)) {
        return { valid: false, query: '', timeRange: '7d', error: 'Search query contains invalid control characters.' };
    }

    const timeRange = typeof rawTimeRange === 'string' ? rawTimeRange.trim() : '7d';
    if (!Object.prototype.hasOwnProperty.call(TIME_RANGE_SECONDS, timeRange)) {
        return { valid: false, query: '', timeRange: '7d', error: 'Time range must be 24h, 7d, or 30d.' };
    }

    return { valid: true, query, timeRange, error: null };
}

/**
 * Score & classify buying-intent tags for an HN text snippet.
 */
export function classifyHnIntent(text, points = 0) {
    const intentTags = [];
    let score = 10;

    for (const rule of HN_INTENT_RULES) {
        if (rule.pattern.test(text)) {
            intentTags.push(rule.tag);
            score += rule.weight;
        }
    }

    if (points >= 50) score += 10;
    else if (points >= 10) score += 5;

    return {
        intentTags,
        intentScore: Math.min(100, score),
    };
}

/**
 * Query Hacker News Algolia API for buying-intent stories & comments.
 */
export async function searchHnBuyingIntent(rawQuery, rawTimeRange = '7d', options = {}) {
    const validated = validateHnSearchInput(rawQuery, rawTimeRange);
    const ctaUrl = 'https://apify.com/vectordata-studio/hn-buying-intent-radar';

    if (!validated.valid) {
        return {
            status: 'error',
            errorMessage: validated.error,
            query: '',
            timeRange: '7d',
            totalHits: 0,
            highIntentCount: 0,
            avgIntentScore: 0,
            signals: [],
            searchedAt: new Date().toISOString(),
            ctaUrl,
        };
    }

    const nowMs = Number.isFinite(options.nowMs) ? options.nowMs : Date.now();
    const minTs = Math.floor(nowMs / 1000) - TIME_RANGE_SECONDS[validated.timeRange];
    const url = `https://hn.algolia.com/api/v1/search_by_date?query=${encodeURIComponent(validated.query)}&tags=${encodeURIComponent('(story,ask_hn,comment)')}&numericFilters=${encodeURIComponent(`created_at_i>${minTs}`)}&hitsPerPage=20`;

    try {
        const res = await fetchJsonWithTimeout(url, {
            timeoutMs: options.timeoutMs,
            fetchImpl: options.fetchImpl,
        });

        if (!res.ok || !isPlainObject(res.data) || !Array.isArray(res.data.hits)) {
            return {
                status: 'error',
                errorMessage: `HN Algolia API returned unexpected response (HTTP ${res.status}).`,
                query: validated.query,
                timeRange: validated.timeRange,
                totalHits: 0,
                highIntentCount: 0,
                avgIntentScore: 0,
                signals: [],
                searchedAt: new Date().toISOString(),
                ctaUrl,
            };
        }

        const signals = [];
        for (const hit of res.data.hits) {
            if (!isPlainObject(hit)) continue;
            const rawId = String(hit.objectID || '').trim();
            if (!/^\d+$/.test(rawId)) continue;

            const tags = Array.isArray(hit._tags) ? hit._tags.map(String) : [];
            const itemType = tags.includes('comment') ? 'comment' : 'story';
            const title = stripHtmlEntities(hit.story_title || hit.title || '');
            const body = stripHtmlEntities(hit.comment_text || hit.story_text || '');
            const combined = `${title} ${body}`.trim();
            if (!combined) continue;

            const points = Number(hit.points) || 0;
            const { intentTags, intentScore } = classifyHnIntent(combined, points);
            const excerpt = (body || title).slice(0, 260);

            signals.push({
                objectId: rawId,
                itemType,
                author: String(hit.author || 'unknown'),
                title: title || excerpt.slice(0, 90),
                excerpt,
                points,
                numComments: Number(hit.num_comments) || 0,
                intentTags,
                intentScore,
                hnUrl: `https://news.ycombinator.com/item?id=${rawId}`,
                externalUrl: sanitizeHttpUrl(hit.url),
                createdAt: typeof hit.created_at === 'string' ? hit.created_at : '',
            });
        }

        signals.sort((a, b) => b.intentScore - a.intentScore || b.points - a.points);

        const highIntentCount = signals.filter((s) => s.intentScore >= 40 || s.intentTags.length > 0).length;
        const avgIntentScore =
            signals.length > 0
                ? Math.round((signals.reduce((sum, s) => sum + s.intentScore, 0) / signals.length) * 10) / 10
                : 0;

        return {
            status: 'ok',
            errorMessage: null,
            query: validated.query,
            timeRange: validated.timeRange,
            totalHits: signals.length,
            highIntentCount,
            avgIntentScore,
            signals,
            searchedAt: new Date().toISOString(),
            ctaUrl,
        };
    } catch (err) {
        const msg = err && err.name === 'AbortError' ? 'HN Algolia search timed out.' : (err instanceof Error ? err.message : 'Network error');
        return {
            status: 'error',
            errorMessage: `HN search failed: ${msg}`,
            query: validated.query,
            timeRange: validated.timeRange,
            totalHits: 0,
            highIntentCount: 0,
            avgIntentScore: 0,
            signals: [],
            searchedAt: new Date().toISOString(),
            ctaUrl,
        };
    }
}

/* -------------------------------------------------------------------------- */
/* Tool #5 & #6: Apple App Store Lookup & Apple Podcast Finder                */
/* -------------------------------------------------------------------------- */

/**
 * Validate iTunes Search query (2..80 chars) and 2-letter lowercase country code.
 * Defaults empty/omitted country to 'us'.
 * @param {unknown} rawQuery
 * @param {unknown} [rawCountry='us']
 * @returns {{ valid: boolean, query: string, country: string, error: string | null }}
 */
export function validateAppStoreSearchInput(rawQuery, rawCountry = 'us') {
    if (typeof rawQuery !== 'string') {
        return { valid: false, query: '', country: 'us', error: 'Enter a search keyword (2–80 characters).' };
    }
    const query = rawQuery.trim();
    if (query.length < 2 || query.length > 80) {
        return { valid: false, query: '', country: 'us', error: 'Search query must be between 2 and 80 characters.' };
    }
    if (/[\u0000-\u001f\u007f]/.test(query)) {
        return { valid: false, query: '', country: 'us', error: 'Search query contains invalid control characters.' };
    }

    let country = 'us';
    if (rawCountry !== undefined && rawCountry !== null && String(rawCountry).trim() !== '') {
        if (typeof rawCountry !== 'string') {
            return { valid: false, query: '', country: 'us', error: 'Country must be a 2-letter ISO code (e.g. us, gb, id).' };
        }
        const cc = rawCountry.trim().toLowerCase();
        if (!/^[a-z]{2}$/.test(cc)) {
            return { valid: false, query: '', country: 'us', error: 'Country must be a 2-letter ISO code (e.g. us, gb, id).' };
        }
        country = cc;
    }

    return { valid: true, query, country, error: null };
}

/**
 * Search Apple App Store apps via iTunes Search API.
 */
export async function searchAppleAppStore(rawQuery, rawCountry = 'us', options = {}) {
    const validated = validateAppStoreSearchInput(rawQuery, rawCountry);
    const ctaUrl = 'https://apify.com/vectordata-studio/apple-app-store-reviews-scraper';

    if (!validated.valid) {
        return {
            status: 'error',
            errorMessage: validated.error,
            query: '',
            country: 'us',
            totalResults: 0,
            apps: [],
            searchedAt: new Date().toISOString(),
            ctaUrl,
        };
    }

    const url = `https://itunes.apple.com/search?term=${encodeURIComponent(validated.query)}&entity=software&country=${encodeURIComponent(validated.country)}&limit=10`;

    try {
        const res = await fetchJsonWithTimeout(url, {
            timeoutMs: options.timeoutMs,
            fetchImpl: options.fetchImpl,
        });

        if (!res.ok || !isPlainObject(res.data) || !Array.isArray(res.data.results)) {
            return {
                status: 'error',
                errorMessage: `Apple iTunes Search API returned unexpected response (HTTP ${res.status}).`,
                query: validated.query,
                country: validated.country,
                totalResults: 0,
                apps: [],
                searchedAt: new Date().toISOString(),
                ctaUrl,
            };
        }

        const apps = [];
        for (const item of res.data.results) {
            if (!isPlainObject(item)) continue;
            const appIdNum = Number(item.trackId);
            if (!Number.isFinite(appIdNum) || appIdNum <= 0) continue;

            const rawRating = Number(item.averageUserRating);
            const rating = Number.isFinite(rawRating) ? Math.round(rawRating * 100) / 100 : null;
            const ratingCount = Number.isFinite(Number(item.userRatingCount)) ? Number(item.userRatingCount) : 0;

            apps.push({
                appId: String(appIdNum),
                appName: typeof item.trackName === 'string' && item.trackName.trim() ? item.trackName.trim() : 'App',
                developer: typeof item.artistName === 'string' && item.artistName.trim() ? item.artistName.trim() : 'Unknown Developer',
                rating,
                ratingCount,
                priceFormatted:
                    typeof item.formattedPrice === 'string' && item.formattedPrice.trim()
                        ? item.formattedPrice.trim()
                        : Number(item.price) === 0
                          ? 'Free'
                          : 'N/A',
                primaryGenre:
                    typeof item.primaryGenreName === 'string' && item.primaryGenreName.trim()
                        ? item.primaryGenreName.trim()
                        : 'Software',
                version: typeof item.version === 'string' && item.version.trim() ? item.version.trim() : 'N/A',
                storeUrl: sanitizeHttpUrl(item.trackViewUrl),
                iconUrl: sanitizeHttpUrl(item.artworkUrl100 || item.artworkUrl60 || item.artworkUrl512),
            });
        }

        return {
            status: 'ok',
            errorMessage: null,
            query: validated.query,
            country: validated.country,
            totalResults: apps.length,
            apps,
            searchedAt: new Date().toISOString(),
            ctaUrl,
        };
    } catch (err) {
        const msg = err && err.name === 'AbortError' ? 'App Store lookup timed out.' : (err instanceof Error ? err.message : 'Network error');
        return {
            status: 'error',
            errorMessage: `App Store search failed: ${msg}`,
            query: validated.query,
            country: validated.country,
            totalResults: 0,
            apps: [],
            searchedAt: new Date().toISOString(),
            ctaUrl,
        };
    }
}

/**
 * Search Apple Podcasts directory via iTunes Search API.
 */
export async function searchApplePodcasts(rawQuery, rawCountry = 'us', options = {}) {
    const validated = validateAppStoreSearchInput(rawQuery, rawCountry);
    const ctaUrl = 'https://apify.com/vectordata-studio/podcast-directory-lead-scraper';

    if (!validated.valid) {
        return {
            status: 'error',
            errorMessage: validated.error,
            query: '',
            country: 'us',
            totalResults: 0,
            podcasts: [],
            searchedAt: new Date().toISOString(),
            ctaUrl,
        };
    }

    const url = `https://itunes.apple.com/search?term=${encodeURIComponent(validated.query)}&media=podcast&country=${encodeURIComponent(validated.country)}&limit=10`;

    try {
        const res = await fetchJsonWithTimeout(url, {
            timeoutMs: options.timeoutMs,
            fetchImpl: options.fetchImpl,
        });

        if (!res.ok || !isPlainObject(res.data) || !Array.isArray(res.data.results)) {
            return {
                status: 'error',
                errorMessage: `Apple Podcasts Search API returned unexpected response (HTTP ${res.status}).`,
                query: validated.query,
                country: validated.country,
                totalResults: 0,
                podcasts: [],
                searchedAt: new Date().toISOString(),
                ctaUrl,
            };
        }

        const podcasts = [];
        for (const item of res.data.results) {
            if (!isPlainObject(item)) continue;
            const colIdNum = Number(item.collectionId || item.trackId);
            if (!Number.isFinite(colIdNum) || colIdNum <= 0) continue;

            const rawTrackCount = Number(item.trackCount);

            podcasts.push({
                collectionId: String(colIdNum),
                podcastName:
                    typeof item.collectionName === 'string' && item.collectionName.trim()
                        ? item.collectionName.trim()
                        : typeof item.trackName === 'string' && item.trackName.trim()
                          ? item.trackName.trim()
                          : 'Podcast',
                artistName:
                    typeof item.artistName === 'string' && item.artistName.trim()
                        ? item.artistName.trim()
                        : 'Unknown Host',
                primaryGenre:
                    typeof item.primaryGenreName === 'string' && item.primaryGenreName.trim()
                        ? item.primaryGenreName.trim()
                        : 'Podcast',
                trackCount: Number.isFinite(rawTrackCount) ? rawTrackCount : 0,
                feedUrl: sanitizeHttpUrl(item.feedUrl),
                itunesUrl: sanitizeHttpUrl(item.collectionViewUrl || item.trackViewUrl),
                artworkUrl: sanitizeHttpUrl(item.artworkUrl100 || item.artworkUrl60 || item.artworkUrl600),
                releaseDate: typeof item.releaseDate === 'string' ? item.releaseDate : '',
            });
        }

        return {
            status: 'ok',
            errorMessage: null,
            query: validated.query,
            country: validated.country,
            totalResults: podcasts.length,
            podcasts,
            searchedAt: new Date().toISOString(),
            ctaUrl,
        };
    } catch (err) {
        const msg = err && err.name === 'AbortError' ? 'Podcast directory search timed out.' : (err instanceof Error ? err.message : 'Network error');
        return {
            status: 'error',
            errorMessage: `Podcast search failed: ${msg}`,
            query: validated.query,
            country: validated.country,
            totalResults: 0,
            podcasts: [],
            searchedAt: new Date().toISOString(),
            ctaUrl,
        };
    }
}
