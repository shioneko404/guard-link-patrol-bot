'use strict';

// Known URL shortener hosts — links through these are resolved once so the
// final destination is judged, not the (opaque) short link.
const SHORTENER_HOSTS = new Set([
  'bit.ly', 't.co', 'tinyurl.com', 'goo.gl', 'ow.ly', 'is.gd', 'buff.ly',
  'cutt.ly', 'rb.gy', 'shorturl.at', 'rebrand.ly', 'bit.do', 't.ly',
  'discord.gg', // handled separately (allowed), but resolve style is similar
  'v.gd', 'tiny.cc', 'lnkd.in', 'soo.gd', 's.id', 'short.gy',
]);

// Official domains that scam links imitate. Anything that *looks* like these
// but isn't exactly one of them is treated as a high-confidence phishing hit.
const IMPERSONATION_TARGETS = [
  { name: 'discord', legit: ['discord.com', 'discord.gg', 'discordapp.com', 'discord.media', 'discordapp.net', 'discordstatus.com'] },
  { name: 'steam', legit: ['steampowered.com', 'steamcommunity.com', 'steamstatic.com'] },
  { name: 'nitro', legit: ['discord.com', 'discordapp.com'] },
];

// Common scam keyword combos in a host/path (nitro giveaways, free gifts…).
const SCAM_PATH_HINTS = [
  'free-nitro', 'freenitro', 'nitro-gift', 'nitrogift', 'discord-nitro',
  'steam-gift', 'free-gift', 'claim-nitro', 'gift-nitro', 'airdrop-claim',
];

function extractUrls(text) {
  if (!text) return [];
  const re = /https?:\/\/[^\s<>()"']+/gi;
  const found = text.match(re) || [];
  // Also catch bare "domain.tld/..." without scheme (common in scams).
  const bareRe = /(?<![@\w.])((?:[a-z0-9-]+\.)+[a-z]{2,})(\/[^\s<>()"']*)?/gi;
  const bare = (text.match(bareRe) || []).map((h) => `http://${h}`);
  return [...new Set([...found, ...bare])];
}

function hostnameOf(url) {
  try {
    return new URL(url).hostname.toLowerCase().replace(/^www\./, '');
  } catch {
    return null;
  }
}

function isWhitelisted(host, whitelist) {
  if (!host) return false;
  return whitelist.some((w) => host === w || host.endsWith(`.${w}`));
}

// Follow redirects once (with a hard timeout) to reveal a shortener's target.
async function resolveRedirect(url) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 6000);
  try {
    const res = await fetch(url, {
      method: 'GET',
      redirect: 'follow',
      signal: controller.signal,
      headers: { 'User-Agent': 'Mozilla/5.0 (compatible; GuardBot/1.0)' },
    });
    return res.url || url;
  } catch {
    return null; // could not resolve
  } finally {
    clearTimeout(timer);
  }
}

// Punycode / homograph hosts (xn--) are a classic phishing trick.
function isPunycode(host) {
  return host.split('.').some((label) => label.startsWith('xn--'));
}

// Raw IPv4 host (e.g. http://185.12.3.4/login) — legit sites don't do this.
function isIpHost(host) {
  return /^\d{1,3}(\.\d{1,3}){3}$/.test(host);
}

// Only long/distinctive brands here — a 1-char typo of these is almost
// always a squat (dlscord, discrod, steamcommunlty). Short brands like
// "steam"/"nitro" are left to the substring check to avoid flagging normal
// words (stream, team…).
const TYPO_BRANDS = ['discord', 'steamcommunity'];

function levenshtein(a, b) {
  const m = a.length;
  const n = b.length;
  const dp = Array.from({ length: m + 1 }, (_, i) => [i, ...Array(n).fill(0)]);
  for (let j = 0; j <= n; j++) dp[0][j] = j;
  for (let i = 1; i <= m; i++) {
    for (let j = 1; j <= n; j++) {
      const cost = a[i - 1] === b[j - 1] ? 0 : 1;
      dp[i][j] = Math.min(dp[i - 1][j] + 1, dp[i][j - 1] + 1, dp[i - 1][j - 1] + cost);
    }
  }
  return dp[m][n];
}

// Looks-like-but-isn't an official domain → impersonation.
function detectImpersonation(host, legitSet) {
  // 1) Contains a brand name but isn't on that brand's legit domain list.
  for (const target of IMPERSONATION_TARGETS) {
    if (!host.includes(target.name)) continue;
    const isLegit = target.legit.some(
      (d) => host === d || host.endsWith(`.${d}`)
    );
    if (!isLegit) return target.name;
  }
  // 2) A domain label is a near-miss typo of a brand (edit distance 1–2)
  //    but the host isn't a legit domain — classic typosquat (dlscord.gift).
  const labels = host.split('.');
  for (const label of labels) {
    if (label.length < 4) continue;
    for (const brand of TYPO_BRANDS) {
      const dist = levenshtein(label, brand);
      if (dist >= 1 && dist <= 2 && !legitSet.has(host)) {
        // exact-brand labels (distance 0) are handled by the whitelist earlier
        return `typosquat:${brand}`;
      }
    }
  }
  return null;
}

const ALL_LEGIT = new Set(
  IMPERSONATION_TARGETS.flatMap((t) => t.legit)
);

function hasScamHint(url) {
  const lower = url.toLowerCase();
  return SCAM_PATH_HINTS.some((h) => lower.includes(h));
}

/**
 * Classify a single URL.
 * Returns { level: 'clean' | 'suspicious' | 'malicious', reason, finalUrl }.
 */
async function classifyUrl(rawUrl, opts) {
  const { whitelist, blockDomains } = opts;
  let host = hostnameOf(rawUrl);
  if (!host) return { level: 'clean', reason: 'unparseable', finalUrl: rawUrl };

  // Explicit admin blocklist — always malicious.
  if (blockDomains.some((d) => host === d || host.endsWith(`.${d}`))) {
    return { level: 'malicious', reason: 'blocklist', finalUrl: rawUrl };
  }

  // Resolve shorteners to judge the real destination.
  let finalUrl = rawUrl;
  const wasShortener = SHORTENER_HOSTS.has(host);
  if (wasShortener && host !== 'discord.gg') {
    const resolved = await resolveRedirect(rawUrl);
    if (!resolved) {
      // Couldn't verify where it goes — suspicious, not an instant kick.
      return { level: 'suspicious', reason: 'unresolvable-shortener', finalUrl: rawUrl };
    }
    finalUrl = resolved;
    host = hostnameOf(resolved) || host;
  }

  // After resolving, whitelisted destination is fine.
  if (isWhitelisted(host, whitelist)) {
    return { level: 'clean', reason: 'whitelist', finalUrl };
  }

  if (blockDomains.some((d) => host === d || host.endsWith(`.${d}`))) {
    return { level: 'malicious', reason: 'blocklist-after-resolve', finalUrl };
  }

  const impersonation = detectImpersonation(host, ALL_LEGIT);
  if (impersonation) {
    return { level: 'malicious', reason: `impersonation:${impersonation}`, finalUrl };
  }

  if (hasScamHint(finalUrl)) {
    return { level: 'malicious', reason: 'scam-keyword', finalUrl };
  }

  if (isPunycode(host)) {
    return { level: 'malicious', reason: 'punycode-homograph', finalUrl };
  }

  if (isIpHost(host)) {
    return { level: 'suspicious', reason: 'ip-host', finalUrl };
  }

  return { level: 'clean', reason: 'no-signal', finalUrl };
}

/**
 * Scan a whole message. Returns the worst finding across all URLs:
 * { level, reason, url, finalUrl } or { level: 'clean' }.
 */
async function scanMessage(content, opts) {
  const urls = extractUrls(content);
  if (urls.length === 0) return { level: 'clean' };

  let worst = { level: 'clean' };
  const rank = { clean: 0, suspicious: 1, malicious: 2 };
  for (const url of urls) {
    const result = await classifyUrl(url, opts);
    if (rank[result.level] > rank[worst.level]) {
      worst = { ...result, url };
      if (worst.level === 'malicious') break; // can't get worse
    }
  }
  return worst;
}

module.exports = { scanMessage, extractUrls, classifyUrl };
