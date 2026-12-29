/**
 * Embedded Zero-Dependency Public Suffix List (PSL) Engine
 *
 * Supports:
 * - Strict IPv4 / IPv6 / numeric literal detection (rejects shortened forms like `0.1`)
 * - ICANN multi-label ccTLDs & gTLDs
 * - PSL wildcard (`*.suffix`) and exception (`!prefix.suffix`) rules
 * - Multi-tenant private hosting suffixes (`github.io`, `vercel.app`, `herokuapp.com`, etc.)
 */

// Exact multi-label public suffixes (ICANN + major multi-tenant private hosting)
const EXACT_PUBLIC_SUFFIXES = new Set<string>([
  // UK
  'co.uk', 'org.uk', 'ac.uk', 'gov.uk', 'me.uk', 'net.uk', 'ltd.uk', 'plc.uk', 'nhs.uk', 'police.uk', 'mod.uk', 'sch.uk',
  // China
  'com.cn', 'net.cn', 'org.cn', 'gov.cn', 'edu.cn', 'ac.cn', 'mil.cn',
  'ah.cn', 'bj.cn', 'cq.cn', 'fj.cn', 'gd.cn', 'gs.cn', 'gx.cn', 'gz.cn',
  'ha.cn', 'hb.cn', 'he.cn', 'hi.cn', 'hk.cn', 'hl.cn', 'hn.cn', 'jl.cn',
  'js.cn', 'jx.cn', 'ln.cn', 'mo.cn', 'nm.cn', 'nx.cn', 'qh.cn', 'sc.cn',
  'sd.cn', 'sh.cn', 'sn.cn', 'sx.cn', 'tj.cn', 'tw.cn', 'xj.cn', 'xz.cn',
  'yn.cn', 'zj.cn',
  // HK / TW / MO
  'com.hk', 'org.hk', 'edu.hk', 'gov.hk', 'net.hk', 'idv.hk',
  'com.tw', 'org.tw', 'edu.tw', 'gov.tw', 'net.tw', 'idv.tw', 'game.tw', 'ebiz.tw', 'club.tw',
  'com.mo', 'org.mo', 'edu.mo', 'gov.mo', 'net.mo',
  // Japan
  'co.jp', 'ne.jp', 'or.jp', 'ac.jp', 'ad.jp', 'ed.jp', 'go.jp', 'gr.jp', 'lg.jp', 'geo.jp',
  // Australia & New Zealand
  'com.au', 'net.au', 'org.au', 'edu.au', 'gov.au', 'asn.au', 'id.au', 'csiro.au',
  'co.nz', 'net.nz', 'org.nz', 'govt.nz', 'ac.nz', 'geek.nz', 'gen.nz', 'kiwi.nz', 'maori.nz', 'school.nz', 'iwi.nz',
  // Korea
  'co.kr', 'ne.kr', 'or.kr', 're.kr', 'pe.kr', 'go.kr', 'mil.kr', 'ac.kr', 'hs.kr', 'ms.kr', 'es.kr', 'sc.kr', 'kg.kr',
  'seoul.kr', 'busan.kr', 'daegu.kr', 'incheon.kr', 'gwangju.kr', 'daejeon.kr', 'ulsan.kr',
  // Southeast Asia
  'com.sg', 'net.sg', 'org.sg', 'gov.sg', 'edu.sg', 'per.sg',
  'com.my', 'net.my', 'org.my', 'gov.my', 'edu.my', 'mil.my', 'name.my',
  'com.vn', 'net.vn', 'org.vn', 'gov.vn', 'edu.vn', 'info.vn', 'int.vn', 'ac.vn', 'biz.vn', 'name.vn', 'pro.vn', 'health.vn',
  'co.id', 'or.id', 'web.id', 'go.id', 'ac.id', 'sch.id', 'mil.id', 'net.id', 'my.id', 'biz.id', 'desa.id', 'ponpes.id',
  'co.th', 'or.th', 'in.th', 'ac.th', 'go.th', 'mi.th', 'net.th',
  'com.ph', 'net.ph', 'org.ph', 'gov.ph', 'edu.ph', 'ngo.ph', 'mil.ph',
  // South Asia
  'co.in', 'net.in', 'org.in', 'gov.in', 'ac.in', 'res.in', 'edu.in', 'nic.in', 'gen.in', 'firm.in', 'ind.in', '5g.in', '6g.in',
  'com.pk', 'net.pk', 'edu.pk', 'org.pk', 'fam.pk', 'biz.pk', 'web.pk', 'gov.pk', 'gob.pk', 'gok.pk', 'gon.pk', 'gop.pk', 'gos.pk',
  'com.lk', 'org.lk', 'edu.lk', 'gov.lk', 'web.lk', 'grp.lk', 'hotel.lk', 'ltd.lk', 'soc.lk', 'assn.lk', 'ngo.lk', 'sch.lk', 'net.lk',
  // Americas
  'com.br', 'net.br', 'org.br', 'gov.br', 'edu.br', 'mil.br', 'art.br', 'blog.br', 'dev.br', 'app.br', 'log.br', 'tec.br',
  'com.mx', 'net.mx', 'org.mx', 'gob.mx', 'edu.mx',
  'com.ar', 'net.ar', 'org.ar', 'gov.ar', 'gob.ar', 'edu.ar', 'int.ar', 'mil.ar', 'tur.ar', 'musica.ar',
  'com.co', 'net.co', 'org.co', 'gov.co', 'edu.co', 'mil.co', 'nom.co',
  'com.pe', 'net.pe', 'org.pe', 'gob.pe', 'edu.pe', 'mil.pe', 'nom.pe',
  'com.ve', 'co.ve', 'net.ve', 'org.ve', 'gob.ve', 'edu.ve', 'info.ve', 'web.ve',
  'com.cl', 'co.cl', 'gob.cl', 'gov.cl', 'mil.cl',
  'com.ec', 'fin.ec', 'med.ec', 'pro.ec', 'org.ec', 'edu.ec', 'gob.ec', 'gov.ec', 'mil.ec', 'net.ec',
  'com.uy', 'edu.uy', 'gub.uy', 'net.uy', 'org.uy',
  'gc.ca',
  // Europe
  'com.tr', 'net.tr', 'org.tr', 'gov.tr', 'edu.tr', 'bel.tr', 'pol.tr', 'gen.tr', 'biz.tr', 'info.tr', 'av.tr', 'dr.tr', 'web.tr', 'name.tr', 'tel.tr', 'tv.tr', 'bbs.tr', 'k12.tr', 'tsk.tr',
  'com.ua', 'net.ua', 'org.ua', 'gov.ua', 'edu.ua', 'in.ua', 'kiev.ua', 'kyiv.ua',
  'co.ru', 'com.ru', 'net.ru', 'org.ru', 'pp.ru', 'msk.ru', 'spb.ru',
  'com.pl', 'net.pl', 'org.pl', 'gov.pl', 'edu.pl', 'info.pl', 'biz.pl', 'waw.pl',
  'co.hu', 'org.hu', 'net.hu', 'gov.hu', 'edu.hu', '2000.hu', 'agrar.hu', 'bolt.hu', 'casino.hu', 'city.hu', 'erotica.hu', 'erotika.hu', 'film.hu', 'forum.hu', 'games.hu', 'hotel.hu', 'info.hu', 'ingatlan.hu', 'jogasz.hu', 'konyvelo.hu', 'lakas.hu', 'media.hu', 'news.hu', 'priv.hu', 'reklam.hu', 'sex.hu', 'shop.hu', 'sport.hu', 'suli.hu', 'szex.hu', 'tm.hu', 'tozsde.hu', 'utazas.hu', 'video.hu',
  'co.at', 'or.at', 'ac.at', 'gv.at', 'priv.at',
  'com.es', 'nom.es', 'org.es', 'gob.es', 'edu.es',
  'com.pt', 'org.pt', 'edu.pt', 'gov.pt', 'net.pt', 'nome.pt', 'publ.pt',
  'gov.it', 'edu.it',
  'asso.fr', 'nom.fr', 'prd.fr', 'presse.fr', 'tm.fr', 'com.fr', 'gouv.fr',
  'ac.be',
  'fh.se', 'org.se', 'pp.se', 'tm.se', 'parti.se', 'press.se', 'fhsk.se', 'komforb.se', 'kommunalforbund.se', 'komvux.se', 'lanarb.se', 'lanbib.se', 'naturbruksgymn.se', 'sshn.se',
  'aland.fi',
  'com.gr', 'net.gr', 'org.gr', 'edu.gr', 'gov.gr',
  'com.ro', 'org.ro', 'tm.ro', 'nt.ro', 'nom.ro', 'info.ro', 'rec.ro', 'arts.ro', 'firm.ro', 'store.ro', 'www.ro',
  'co.rs', 'org.rs', 'edu.rs', 'ac.rs', 'gov.rs', 'in.rs',
  'com.hr', 'from.hr', 'iz.hr', 'name.hr',
  // Middle East & Africa
  'co.il', 'org.il', 'net.il', 'ac.il', 'gov.il', 'muni.il', 'idf.il', 'k12.il',
  'co.za', 'org.za', 'net.za', 'gov.za', 'ac.za', 'edu.za', 'web.za', 'law.za', 'mil.za', 'nom.za', 'school.za', 'tm.za',
  'co.ke', 'or.ke', 'ne.ke', 'go.ke', 'ac.ke', 'sc.ke', 'me.ke', 'mobi.ke', 'info.ke',
  'com.ng', 'org.ng', 'gov.ng', 'edu.ng', 'net.ng', 'sch.ng', 'name.ng', 'mobi.ng',
  'com.eg', 'edu.eg', 'eun.eg', 'gov.eg', 'mil.eg', 'name.eg', 'net.eg', 'org.eg', 'sci.eg',
  'com.sa', 'net.sa', 'org.sa', 'gov.sa', 'med.sa', 'pub.sa', 'edu.sa', 'sch.sa',
  'co.ae', 'net.ae', 'org.ae', 'gov.ae', 'ac.ae', 'sch.ae', 'mil.ae', 'pro.ae', 'name.ae',
  'co.ma', 'net.ma', 'org.ma', 'gov.ma', 'ac.ma', 'press.ma',
  'co.tz', 'ac.tz', 'go.tz', 'or.tz', 'ne.tz', 'mil.tz', 'sc.tz', 'hotel.tz', 'mobi.tz', 'tv.tz', 'info.tz', 'me.tz',
  'co.ug', 'or.ug', 'ac.ug', 'sc.ug', 'go.ug', 'ne.ug', 'org.ug', 'com.ug',
  'co.zw', 'org.zw', 'gov.zw', 'ac.zw',
  'com.gh', 'edu.gh', 'gov.gh', 'org.gh', 'mil.gh',
  // ICANN secondary / CentralNic
  'eu.org', 'eu.com', 'us.com', 'uk.com', 'uk.net', 'gb.com', 'gb.net',
  'de.com', 'jpn.com', 'jp.net', 'cn.com', 'br.com', 'sa.com', 'za.com',
  'ar.com', 'hu.com', 'no.com', 'qc.com', 'ru.com', 'se.com', 'se.net',
  'uy.com', 'ae.org', 'africa.com', 'gr.com', 'in.net', 'co.com', 'mex.com',
  'hk.com', 'co.nl', 'co.de', 'com.de',
  // Major Multi-Tenant Private Hosting / Cloud / PaaS Suffixes (PSL PRIVATE section)
  'github.io', 'github.dev',
  'gitlab.io',
  'bitbucket.io',
  'codeberg.page',
  'srht.site',
  'vercel.app', 'now.sh',
  'netlify.app', 'netlify.com',
  'pages.dev', 'workers.dev', 'r2.dev', 'trycloudflare.com',
  'herokuapp.com', 'herokudns.com', 'herokuspace.com',
  'azurewebsites.net', 'azurestaticapps.net', 'azure-api.net', 'cloudapp.azure.com', 'trafficmanager.net', 'blob.core.windows.net',
  'firebaseapp.com', 'web.app', 'firebaseio.com',
  'appspot.com', 'run.app', 'cloudfunctions.net',
  'cloudfront.net', 's3.amazonaws.com', 'amplifyapp.com',
  'compute.amazonaws.com', 'compute-1.amazonaws.com', 'elb.amazonaws.com', 's3-website.amazonaws.com',
  'execute-api.amazonaws.com',
  'execute-api.us-east-1.amazonaws.com', 'execute-api.us-east-2.amazonaws.com',
  'execute-api.us-west-1.amazonaws.com', 'execute-api.us-west-2.amazonaws.com',
  'execute-api.eu-west-1.amazonaws.com', 'execute-api.eu-central-1.amazonaws.com',
  'execute-api.ap-southeast-1.amazonaws.com', 'execute-api.ap-northeast-1.amazonaws.com',
  'myshopify.com',
  'blogspot.com', 'blogspot.co.uk', 'blogspot.de', 'blogspot.jp', 'blogspot.fr', 'blogspot.ca', 'blogspot.com.au', 'blogspot.in',
  'wordpress.com',
  'tumblr.com',
  'wixsite.com',
  'webflow.io',
  'squarespace.com',
  'fly.dev',
  'onrender.com',
  'railway.app', 'up.railway.app',
  'replit.dev', 'repl.co',
  'glitch.me',
  'deno.dev', 'deno.net',
  'surge.sh',
  'neocities.org',
  'duckdns.org', 'ddns.net', 'no-ip.org', 'no-ip.biz', 'no-ip.info', 'myfritz.net',
  'ngrok.io', 'ngrok-free.app', 'ngrok.app', 'loca.lt',
  'js.org',
  'pythonanywhere.com',
  '000webhostapp.com',
  'pantheonsite.io',
  'b-cdn.net', 'fastly.net', 'akamaized.net', 'edgekey.net', 'edgesuite.net',
  'zendesk.com',
  'force.com', 'my.salesforce.com',
  'notion.site',
  'ghost.io',
  'substack.com',
  'carrd.co',
  'itch.io',
  'readthedocs.io', 'readthedocs.org',
  'gitbook.io',
  'supabase.co', 'supabase.in',
  'convex.site', 'convex.cloud',
  'val.run',
  'koyeb.app',
  'zeabur.app',
  'adaptable.app',
  'cyclic.app',
  'deta.dev', 'deta.app',
  'modal.run',
  'hf.space',
  'streamlit.app',
  'gradio.live',
  'shinyapps.io',
  'r-universe.dev',
]);

// Wildcard PSL rules (`*.<key>`), stored without leading `*.`
const WILDCARD_PUBLIC_SUFFIXES = new Set<string>([
  // ICANN ccTLD wildcards
  'bd',
  'ck',
  'er',
  'fk',
  'jm',
  'kh',
  'kw',
  'mm',
  'np',
  'pg',
  'ye',
  'sch.uk',
  'nom.ad',
  // Japan designated city subdomains
  'kawasaki.jp',
  'kitakyushu.jp',
  'kobe.jp',
  'nagoya.jp',
  'sapporo.jp',
  'sendai.jp',
  'yokohama.jp',
  // Cloud wildcards
  'compute.amazonaws.com',
  'compute-1.amazonaws.com',
  'elb.amazonaws.com',
  's3-website.amazonaws.com',
  'platform.sh',
  'platformsh.site',
  'hstgr.cloud',
]);

// Exception PSL rules (`!<entry>`), stored without leading `!`
const EXCEPTION_PUBLIC_SUFFIXES = new Set<string>([
  'www.ck',
  'city.kawasaki.jp',
  'city.kitakyushu.jp',
  'city.kobe.jp',
  'city.nagoya.jp',
  'city.sapporo.jp',
  'city.sendai.jp',
  'city.yokohama.jp',
  'educ.ar',
]);

/**
 * Detect IPv4, IPv6, and shortened/numeric IP literals (e.g. `127.0.0.1`, `[::1]`, `0.1`, `2130706433`).
 */
export function isIpLiteral(hostname: string): boolean {
  const raw = hostname.trim().toLowerCase().replace(/\.$/, '');
  if (!raw) return false;

  // Bracketed or unbracketed IPv6
  if (raw.startsWith('[') && raw.endsWith(']')) {
    return raw.slice(1, -1).includes(':');
  }
  if (raw.includes(':')) {
    return /^[0-9a-f:.]+$/i.test(raw);
  }

  // Standard dotted-quad IPv4
  if (/^\d{1,3}(?:\.\d{1,3}){3}$/.test(raw)) {
    const octets = raw.split('.');
    if (octets.every((o) => Number(o) <= 255)) {
      return true;
    }
  }

  // Shortened / decimal / hex / octal IPv4 forms like `0.1`, `127.1`, `2130706433`, `0x7f.0.0.1`, `999.999.999.999`
  if (/^(?:\d+|0x[0-9a-f]+)(?:\.(?:\d+|0x[0-9a-f]+))*$/i.test(raw)) {
    return true;
  }

  return false;
}

/**
 * Normalize and validate a DNS hostname (strips trailing dot, lowercases).
 * Returns null for empty, malformed, numeric-TLD, or IP literal inputs.
 */
export function normalizeDnsHostname(hostname: string): string | null {
  const clean = hostname.trim().toLowerCase().replace(/\.$/, '');
  if (!clean || clean.length > 253) return null;
  if (isIpLiteral(clean)) return null;
  if (clean.startsWith('.') || clean.includes('..') || /\s/.test(clean)) return null;

  const labels = clean.split('.');
  for (const label of labels) {
    if (!label || label.length > 63) return null;
    if (label.startsWith('-') || label.endsWith('-')) return null;
  }
  if (/^\d+$/.test(labels[labels.length - 1])) {
    return null;
  }
  return clean;
}

/**
 * Return the public suffix (eTLD) for a valid DNS hostname according to PSL rules,
 * or null if the hostname is invalid or an IP literal.
 */
export function getPublicSuffix(hostname: string): string | null {
  const clean = normalizeDnsHostname(hostname);
  if (!clean) return null;

  const labels = clean.split('.');
  const n = labels.length;

  // 1. Check exception rules first (highest priority in PSL)
  for (let i = 0; i < n; i++) {
    const candidate = labels.slice(i).join('.');
    if (EXCEPTION_PUBLIC_SUFFIXES.has(candidate)) {
      // For `!city.yokohama.jp`, the public suffix is `yokohama.jp` (one label shorter)
      return labels.slice(i + 1).join('.') || null;
    }
  }

  // 2. Find longest matching exact or wildcard rule
  let bestLen = 1; // Implicit `*` PSL rule: rightmost single label is always a public suffix
  for (let i = 0; i < n; i++) {
    const candidate = labels.slice(i).join('.');
    const candidateLen = n - i;
    if (EXACT_PUBLIC_SUFFIXES.has(candidate) && candidateLen > bestLen) {
      bestLen = candidateLen;
    }
    if (i > 0) {
      // Check `*.<candidate>` matching `labels[i-1].<candidate>` (total length = candidateLen + 1)
      const wildcardLen = candidateLen + 1;
      if (WILDCARD_PUBLIC_SUFFIXES.has(candidate) && wildcardLen > bestLen) {
        bestLen = wildcardLen;
      }
    }
  }

  return labels.slice(n - bestLen).join('.');
}

/**
 * Return true if `hostname` is itself a public suffix (eTLD) with no registrable label.
 */
export function isPublicSuffix(hostname: string): boolean {
  const clean = normalizeDnsHostname(hostname);
  if (!clean) return false;
  const psl = getPublicSuffix(clean);
  return psl === clean;
}

/**
 * Return the registrable base domain (`eTLD+1`) for `hostname`:
 * - Returns `localhost` or IP literals unchanged (for host-based URI matching).
 * - Returns `''` if `hostname` is itself a public suffix (e.g. `co.uk`, `github.io`).
 * - Returns `<registrable>.<psl>` otherwise.
 */
export function getBaseDomain(hostname: string): string {
  const raw = hostname.trim().toLowerCase().replace(/\.$/, '');
  if (!raw) return '';
  if (raw === 'localhost' || isIpLiteral(raw)) {
    return raw;
  }
  const clean = normalizeDnsHostname(raw);
  if (!clean) return '';

  const psl = getPublicSuffix(clean);
  if (!psl) return '';

  const labels = clean.split('.');
  const pslLabels = psl.split('.');
  if (labels.length <= pslLabels.length) {
    // Host is itself a public suffix (no registrable domain)
    return '';
  }
  return labels.slice(-(pslLabels.length + 1)).join('.');
}
