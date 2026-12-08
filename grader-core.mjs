/**
 * VectorData Studio — Pure Client-Side Email Deliverability & DMARC Grader Core
 * Zero dependencies, ESM compatible with both browser and Node.js.
 */

export const DOH_ENDPOINT = 'https://cloudflare-dns.com/dns-query';

export const DEFAULT_DKIM_SELECTORS = Object.freeze([
    'google',
    'selector1',
    'selector2',
    'k1',
    's1',
    'default',
    'mail',
    'dkim',
]);

export const ISSUE_DESCRIPTIONS = Object.freeze({
    INVALID_DOMAIN: 'Enter a valid domain name (e.g. stripe.com).',
    DOMAIN_NOT_FOUND: 'Domain does not exist or has no public DNS records (NXDOMAIN).',
    NO_MX_RECORD: 'No MX records detected — domain cannot receive inbound email replies.',
    MISSING_SPF: 'Missing SPF record (v=spf1) — receiving servers cannot verify authorized senders.',
    SPF_ALLOWS_ALL_PLUS_ALL: 'SPF ends with +all, allowing any server on the internet to spoof this domain.',
    SPF_EXCEEDS_10_DNS_LOOKUPS: 'SPF exceeds the RFC 7208 limit of 10 DNS lookups, causing PermError rejections.',
    MISSING_DMARC: 'Missing DMARC record (_dmarc) — domain is unprotected against phishing spoofing.',
    DMARC_POLICY_NONE_UNENFORCED: 'DMARC is set to p=none (monitoring only) and does not block spoofed emails.',
    DMARC_POLICY_NOT_REJECT: 'DMARC is set to p=quarantine; upgrade to p=reject for maximum protection.',
    MISSING_DMARC_RUA_REPORTING: 'DMARC lacks a rua=mailto: address for aggregate delivery failure reports.',
    NO_COMMON_DKIM_SELECTOR_FOUND: 'No common DKIM selector detected (checked google, selector1/2, k1, s1, default, mail, dkim).',
});

/**
 * Normalize raw domain, URL, or email input into a clean lowercase hostname.
 * @param {unknown} raw
 * @returns {string}
 */
export function normalizeDomainInput(raw) {
    if (typeof raw !== 'string') return '';
    const trimmed = raw.trim().toLowerCase();
    if (!trimmed) return '';

    if (trimmed.includes('@') && !/^https?:\/\//i.test(trimmed)) {
        const parts = trimmed.split('@');
        const afterAt = parts[parts.length - 1] || '';
        return afterAt
            .replace(/^www\./, '')
            .split(/[/?#:]/)[0]
            .replace(/\.+$/, '');
    }

    const withProto = /^https?:\/\//i.test(trimmed) ? trimmed : `https://${trimmed}`;
    try {
        const parsed = new URL(withProto);
        return parsed.hostname
            .replace(/^www\./, '')
            .replace(/\.+$/, '')
            .toLowerCase();
    } catch {
        return trimmed
            .replace(/^www\./, '')
            .split(/[/?#:]/)[0]
            .replace(/\.+$/, '');
    }
}

/**
 * Validate a normalized domain name against DNS hostname rules.
 * @param {string} domain
 * @returns {boolean}
 */
export function isValidDomain(domain) {
    if (typeof domain !== 'string') return false;
    if (!domain || domain.length > 253) return false;
    if (!domain.includes('.')) return false;
    if (/^\d{1,3}(\.\d{1,3}){3}$/.test(domain)) return false;

    const labels = domain.split('.');
    if (labels.length < 2) return false;

    for (const label of labels) {
        if (!label || label.length > 63) return false;
        if (!/^[a-z0-9-]+$/i.test(label)) return false;
        if (label.startsWith('-') || label.endsWith('-')) return false;
    }

    const tld = labels[labels.length - 1];
    if (tld.length < 2 || /^\d+$/.test(tld)) return false;

    return true;
}

/**
 * Parse Cloudflare DNS-over-HTTPS TXT `data` field (handles quoted & multi-chunk TXT strings).
 * @param {unknown} rawData
 * @returns {string}
 */
export function parseDohTxtData(rawData) {
    if (typeof rawData !== 'string') return '';
    const trimmed = rawData.trim();
    if (!trimmed) return '';

    if (trimmed.includes('"')) {
        const chunks = [];
        const regex = /"((?:\\.|[^"\\])*)"/g;
        let match;
        while ((match = regex.exec(trimmed)) !== null) {
            chunks.push(match[1].replace(/\\"/g, '"').replace(/\\\\/g, '\\'));
        }
        if (chunks.length > 0) {
            return chunks.join('');
        }
    }

    return trimmed.replace(/^"|"$/g, '');
}

/**
 * Parse Cloudflare DNS-over-HTTPS MX `data` field (`"<priority> <exchange>"`).
 * @param {unknown} rawData
 * @returns {{ priority: number, exchange: string } | null}
 */
export function parseDohMxData(rawData) {
    if (typeof rawData !== 'string') return null;
    const match = rawData.trim().match(/^(\d+)\s+(\S+)$/);
    if (!match) return null;

    const priority = Number(match[1]);
    const exchange = match[2].replace(/\.+$/, '').toLowerCase();
    if (!Number.isFinite(priority) || !exchange) return null;

    return { priority, exchange };
}

/**
 * Detect email provider from MX hostnames.
 * @param {string[]} mxHosts
 * @returns {string}
 */
export function detectEmailProvider(mxHosts) {
    if (!Array.isArray(mxHosts) || mxHosts.length === 0) return 'None';
    const joined = mxHosts.join(' ').toLowerCase();

    if (joined.includes('google.com') || joined.includes('googlemail.com') || joined.includes('smtp.google.com')) {
        return 'Google Workspace';
    }
    if (joined.includes('protection.outlook.com') || joined.includes('mail.protection.outlook.com')) {
        return 'Microsoft 365';
    }
    if (joined.includes('pphosted.com') || joined.includes('proofpoint')) return 'Proofpoint';
    if (joined.includes('mimecast.com')) return 'Mimecast';
    if (joined.includes('zoho.com') || joined.includes('zoho.eu') || joined.includes('zoho.in')) return 'Zoho Mail';
    if (joined.includes('amazonses.com')) return 'AWS SES';
    if (joined.includes('messagingengine.com')) return 'Fastmail';
    if (joined.includes('protonmail.ch') || joined.includes('proton.ch')) return 'Proton Mail';
    if (joined.includes('mx.cloudflare.net')) return 'Cloudflare Email';
    return 'Custom/Other';
}

/**
 * Parse SPF TXT records and calculate RFC 7208 DNS lookup count.
 * @param {string[]} txtRecords
 */
export function parseSpfRecord(txtRecords) {
    const list = Array.isArray(txtRecords) ? txtRecords : [];
    const spf = list.find((r) => typeof r === 'string' && /^v=spf1(?:\s|$)/i.test(r.trim())) || null;

    if (!spf) {
        return {
            hasSpf: false,
            spfRecord: null,
            spfLookupCount: 0,
            exceedsRfcLimit: false,
            spfQualifier: 'none',
            includes: [],
        };
    }

    const tokens = spf.trim().split(/\s+/);
    let lookupCount = 0;
    const includes = [];
    let qualifier = 'none';

    for (const tok of tokens) {
        const lower = tok.toLowerCase();
        if (lower.startsWith('include:')) {
            lookupCount += 1;
            includes.push(tok.slice('include:'.length));
        } else if (lower.startsWith('redirect=')) {
            lookupCount += 1;
        } else if (/^[+\-~?]?(a|mx|ptr)(:|\/|$)/.test(lower) || lower.startsWith('exists:')) {
            lookupCount += 1;
        }

        if (lower === '-all') qualifier = '-all';
        else if (lower === '~all') qualifier = '~all';
        else if (lower === '?all') qualifier = '?all';
        else if (lower === '+all') qualifier = '+all';
    }

    return {
        hasSpf: true,
        spfRecord: spf,
        spfLookupCount: lookupCount,
        exceedsRfcLimit: lookupCount > 10,
        spfQualifier: qualifier,
        includes,
    };
}

/**
 * Parse DMARC TXT records (`_dmarc.<domain>`).
 * @param {string[]} txtRecords
 */
export function parseDmarcRecord(txtRecords) {
    const list = Array.isArray(txtRecords) ? txtRecords : [];
    const dmarc = list.find((r) => typeof r === 'string' && /^v=dmarc1(?:\s|;|$)/i.test(r.trim())) || null;

    if (!dmarc) {
        return {
            hasDmarc: false,
            dmarcRecord: null,
            dmarcPolicy: 'missing',
            subdomainPolicy: null,
            pct: null,
            hasRua: false,
        };
    }

    const pMatch = dmarc.match(/(?:^|[\s;])p\s*=\s*(reject|quarantine|none)\b/i);
    const spMatch = dmarc.match(/(?:^|[\s;])sp\s*=\s*(reject|quarantine|none)\b/i);
    const pctMatch = dmarc.match(/(?:^|[\s;])pct\s*=\s*(\d+)/i);
    const hasRua = /(?:^|[\s;])rua\s*=\s*mailto:/i.test(dmarc);

    const rawPolicy = pMatch ? pMatch[1].toLowerCase() : 'none';
    const dmarcPolicy =
        rawPolicy === 'reject' || rawPolicy === 'quarantine' || rawPolicy === 'none'
            ? rawPolicy
            : 'none';

    return {
        hasDmarc: true,
        dmarcRecord: dmarc,
        dmarcPolicy,
        subdomainPolicy: spMatch ? spMatch[1].toLowerCase() : null,
        pct: pctMatch ? Math.min(100, Math.max(0, Number(pctMatch[1]))) : 100,
        hasRua,
    };
}

/**
 * Compute 0-100 deliverability score, spoofing risk, issues, and summary hook.
 */
export function scoreDeliverabilityReport(params) {
    let score = 0;
    const issues = [];

    if (params.mxHosts.length > 0) score += 15;
    else issues.push('NO_MX_RECORD');

    if (params.spf.hasSpf) {
        score += 20;
        if (params.spf.spfQualifier === '-all' || params.spf.spfQualifier === '~all') {
            score += 5;
        } else if (params.spf.spfQualifier === '+all') {
            issues.push('SPF_ALLOWS_ALL_PLUS_ALL');
        }
        if (params.spf.exceedsRfcLimit) {
            issues.push('SPF_EXCEEDS_10_DNS_LOOKUPS');
        } else {
            score += 5;
        }
    } else {
        issues.push('MISSING_SPF');
    }

    if (params.dmarc.hasDmarc) {
        if (params.dmarc.dmarcPolicy === 'reject') {
            score += 30;
        } else if (params.dmarc.dmarcPolicy === 'quarantine') {
            score += 22;
            issues.push('DMARC_POLICY_NOT_REJECT');
        } else {
            score += 10;
            issues.push('DMARC_POLICY_NONE_UNENFORCED');
        }
        if (params.dmarc.hasRua) score += 5;
        else issues.push('MISSING_DMARC_RUA_REPORTING');
    } else {
        issues.push('MISSING_DMARC');
    }

    if (params.dkimSelectorsFound.length > 0) score += 15;
    else issues.push('NO_COMMON_DKIM_SELECTOR_FOUND');

    if (params.hasMtaSts) score += 3;
    if (params.hasBimi) score += 2;

    score = Math.max(0, Math.min(100, score));

    let spoofingRisk = 'HIGH';
    if (params.dmarc.dmarcPolicy === 'reject' && params.spf.hasSpf && !params.spf.exceedsRfcLimit) {
        spoofingRisk = 'LOW';
    } else if (
        params.dmarc.dmarcPolicy === 'quarantine' ||
        (params.dmarc.dmarcPolicy === 'none' && params.spf.hasSpf)
    ) {
        spoofingRisk = 'MEDIUM';
    }

    const hookReasons = [];
    if (!params.dmarc.hasDmarc) {
        hookReasons.push('has no DMARC record (leaving the domain open to phishing spoofing)');
    } else if (params.dmarc.dmarcPolicy === 'none') {
        hookReasons.push('has DMARC set to p=none (monitoring only, not blocking spoofed emails)');
    }
    if (!params.spf.hasSpf) {
        hookReasons.push('is missing an SPF record');
    } else if (params.spf.exceedsRfcLimit) {
        hookReasons.push(
            `exceeds the RFC 7208 10-lookup SPF limit (${params.spf.spfLookupCount} lookups, causing silent inbox rejections)`,
        );
    }
    if (params.dkimSelectorsFound.length === 0) {
        hookReasons.push('has no common DKIM selector detected');
    }

    const outreachHook =
        hookReasons.length > 0
            ? `${params.domain} (${params.emailProvider}) scored ${score}/100 on email deliverability with ${spoofingRisk} spoofing risk because it ${hookReasons.slice(0, 2).join(' and ')}.`
            : `${params.domain} (${params.emailProvider}) scored ${score}/100 with enforced DMARC (${params.dmarc.dmarcPolicy}) and clean SPF/DKIM authentication.`;

    return {
        deliverabilityScore: score,
        spoofingRisk,
        issues,
        outreachHook,
    };
}

/**
 * Query Cloudflare DNS-over-HTTPS JSON endpoint with bounded AbortController timeout.
 * @param {string} name
 * @param {string} type
 * @param {{ timeoutMs?: number, fetchImpl?: typeof fetch }} [options]
 */
export async function queryCloudflareDoh(name, type, options = {}) {
    const timeoutMs = Number.isFinite(options.timeoutMs) ? Math.max(1000, Math.min(20000, options.timeoutMs)) : 8000;
    const fetchImpl = options.fetchImpl || globalThis.fetch;
    if (typeof fetchImpl !== 'function') {
        throw new Error('Fetch API is unavailable in this environment.');
    }

    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);

    try {
        const url = `${DOH_ENDPOINT}?name=${encodeURIComponent(name)}&type=${encodeURIComponent(type)}`;
        const response = await fetchImpl(url, {
            method: 'GET',
            headers: {
                Accept: 'application/dns-json',
            },
            signal: controller.signal,
        });

        if (!response.ok) {
            throw new Error(`DNS-over-HTTPS HTTP ${response.status}`);
        }

        const payload = await response.json();
        return {
            Status: typeof payload?.Status === 'number' ? payload.Status : 0,
            Answer: Array.isArray(payload?.Answer) ? payload.Answer : [],
        };
    } finally {
        clearTimeout(timer);
    }
}

function extractTxtStrings(answerList) {
    return (Array.isArray(answerList) ? answerList : [])
        .filter((rec) => rec && rec.type === 16 && typeof rec.data === 'string')
        .map((rec) => parseDohTxtData(rec.data))
        .filter(Boolean);
}

function hasDkimRecordAnswer(answerList) {
    return (Array.isArray(answerList) ? answerList : []).some(
        (rec) => rec && (rec.type === 16 || rec.type === 5) && typeof rec.data === 'string' && rec.data.trim().length > 0,
    );
}

/**
 * Run a full pure-DNS deliverability & DMARC audit for a single domain via DoH.
 * @param {string} rawDomain
 * @param {{ queryDns?: (name: string, type: string) => Promise<{ Status: number, Answer: any[] }>, extraSelectors?: string[], timeoutMs?: number }} [options]
 */
export async function auditDomain(rawDomain, options = {}) {
    const domain = normalizeDomainInput(rawDomain);
    const auditedAt = new Date().toISOString();

    if (!isValidDomain(domain)) {
        return {
            domain: typeof rawDomain === 'string' ? rawDomain.trim() : '',
            status: 'error',
            errorMessage: ISSUE_DESCRIPTIONS.INVALID_DOMAIN,
            emailProvider: 'None',
            mxHosts: [],
            hasSpf: false,
            spfRecord: null,
            spfLookupCount: 0,
            exceedsRfcLimit: false,
            spfQualifier: 'none',
            spfIncludes: [],
            hasDmarc: false,
            dmarcRecord: null,
            dmarcPolicy: 'missing',
            dmarcSubdomainPolicy: null,
            dmarcPct: null,
            hasDmarcReporting: false,
            dkimSelectorsFound: [],
            hasBimi: false,
            hasMtaSts: false,
            spoofingRisk: 'HIGH',
            deliverabilityScore: 0,
            issues: ['INVALID_DOMAIN'],
            outreachHook: '',
            auditedAt,
        };
    }

    const resolver =
        typeof options.queryDns === 'function'
            ? options.queryDns
            : (name, type) => queryCloudflareDoh(name, type, { timeoutMs: options.timeoutMs });

    const safeQuery = async (name, type) => {
        try {
            return await resolver(name, type);
        } catch {
            return { Status: -1, Answer: [] };
        }
    };

    const extraSelectors = Array.isArray(options.extraSelectors)
        ? options.extraSelectors
              .filter((s) => typeof s === 'string')
              .map((s) => s.trim().toLowerCase())
              .filter((s) => /^[a-z0-9._-]+$/i.test(s))
        : [];
    const selectors = Array.from(new Set([...DEFAULT_DKIM_SELECTORS, ...extraSelectors]));

    const [mxRes, rootTxtRes, dmarcRes, bimiRes, mtaStsRes, dkimResults] = await Promise.all([
        safeQuery(domain, 'MX'),
        safeQuery(domain, 'TXT'),
        safeQuery(`_dmarc.${domain}`, 'TXT'),
        safeQuery(`default._bimi.${domain}`, 'TXT'),
        safeQuery(`_mta-sts.${domain}`, 'TXT'),
        Promise.all(
            selectors.map(async (sel) => {
                const res = await safeQuery(`${sel}._domainkey.${domain}`, 'TXT');
                return { sel, ok: hasDkimRecordAnswer(res.Answer) };
            }),
        ),
    ]);

    const mxEntries = mxRes.Answer
        .filter((rec) => rec && rec.type === 15)
        .map((rec) => parseDohMxData(rec.data))
        .filter(Boolean)
        .sort((a, b) => a.priority - b.priority);

    const mxHosts = mxEntries.map((m) => m.exchange);
    const rootTxt = extractTxtStrings(rootTxtRes.Answer);
    const dmarcTxt = extractTxtStrings(dmarcRes.Answer);
    const bimiTxt = extractTxtStrings(bimiRes.Answer);
    const mtaStsTxt = extractTxtStrings(mtaStsRes.Answer);

    if (mxHosts.length === 0 && rootTxt.length === 0 && dmarcTxt.length === 0) {
        const [aRes, nsRes] = await Promise.all([safeQuery(domain, 'A'), safeQuery(domain, 'NS')]);
        const hasA = aRes.Answer.length > 0;
        const hasNs = nsRes.Answer.length > 0;

        if (mxRes.Status === 3 || rootTxtRes.Status === 3 || (!hasA && !hasNs)) {
            return {
                domain,
                status: 'error',
                errorMessage: ISSUE_DESCRIPTIONS.DOMAIN_NOT_FOUND,
                emailProvider: 'None',
                mxHosts: [],
                hasSpf: false,
                spfRecord: null,
                spfLookupCount: 0,
                exceedsRfcLimit: false,
                spfQualifier: 'none',
                spfIncludes: [],
                hasDmarc: false,
                dmarcRecord: null,
                dmarcPolicy: 'missing',
                dmarcSubdomainPolicy: null,
                dmarcPct: null,
                hasDmarcReporting: false,
                dkimSelectorsFound: [],
                hasBimi: false,
                hasMtaSts: false,
                spoofingRisk: 'HIGH',
                deliverabilityScore: 0,
                issues: ['DOMAIN_NOT_FOUND'],
                outreachHook: '',
                auditedAt,
            };
        }
    }

    const emailProvider = detectEmailProvider(mxHosts);
    const spf = parseSpfRecord(rootTxt);
    const dmarc = parseDmarcRecord(dmarcTxt);
    const dkimSelectorsFound = dkimResults.filter((d) => d.ok).map((d) => d.sel);
    const hasBimi = bimiTxt.some((r) => /v=bimi1/i.test(r));
    const hasMtaSts = mtaStsTxt.some((r) => /v=stsv1/i.test(r));

    const scored = scoreDeliverabilityReport({
        domain,
        mxHosts,
        emailProvider,
        spf,
        dmarc,
        dkimSelectorsFound,
        hasBimi,
        hasMtaSts,
    });

    return {
        domain,
        status: 'ok',
        errorMessage: null,
        emailProvider,
        mxHosts,
        hasSpf: spf.hasSpf,
        spfRecord: spf.spfRecord,
        spfLookupCount: spf.spfLookupCount,
        exceedsRfcLimit: spf.exceedsRfcLimit,
        spfQualifier: spf.spfQualifier,
        spfIncludes: spf.includes,
        hasDmarc: dmarc.hasDmarc,
        dmarcRecord: dmarc.dmarcRecord,
        dmarcPolicy: dmarc.dmarcPolicy,
        dmarcSubdomainPolicy: dmarc.subdomainPolicy,
        dmarcPct: dmarc.pct,
        hasDmarcReporting: dmarc.hasRua,
        dkimSelectorsFound,
        hasBimi,
        hasMtaSts,
        spoofingRisk: scored.spoofingRisk,
        deliverabilityScore: scored.deliverabilityScore,
        issues: scored.issues,
        outreachHook: scored.outreachHook,
        auditedAt,
    };
}
