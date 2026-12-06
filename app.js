/* =============================================================
   JWT Inspector
   Decode, explain and verify JSON Web Tokens entirely client side.
   No network requests, no storage, no analytics.
   ============================================================= */
'use strict';

/* ------------------------ encoding ------------------------ */

function b64urlToBytes(input) {
  let s = input.replace(/-/g, '+').replace(/_/g, '/');
  const pad = s.length % 4;
  if (pad) s += '='.repeat(4 - pad);
  const bin = atob(s);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

function b64urlToString(input) {
  return new TextDecoder().decode(b64urlToBytes(input));
}

function bytesToB64url(bytes) {
  let bin = '';
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function pemToArrayBuffer(pem) {
  const body = pem
    .replace(/-----BEGIN [^-]+-----/g, '')
    .replace(/-----END [^-]+-----/g, '')
    .replace(/\s+/g, '');
  const bin = atob(body);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out.buffer;
}

/* ------------------------- helpers ------------------------ */

const $ = (id) => document.getElementById(id);

const ALG_INFO = {
  HS256: { family: 'HMAC', hash: 'SHA-256' },
  HS384: { family: 'HMAC', hash: 'SHA-384' },
  HS512: { family: 'HMAC', hash: 'SHA-512' },
  RS256: { family: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' },
  RS384: { family: 'RSASSA-PKCS1-v1_5', hash: 'SHA-384' },
  RS512: { family: 'RSASSA-PKCS1-v1_5', hash: 'SHA-512' },
  PS256: { family: 'RSA-PSS', hash: 'SHA-256', saltLength: 32 },
  PS384: { family: 'RSA-PSS', hash: 'SHA-384', saltLength: 48 },
  PS512: { family: 'RSA-PSS', hash: 'SHA-512', saltLength: 64 },
  ES256: { family: 'ECDSA', hash: 'SHA-256', namedCurve: 'P-256' },
  ES384: { family: 'ECDSA', hash: 'SHA-384', namedCurve: 'P-384' },
  ES512: { family: 'ECDSA', hash: 'SHA-512', namedCurve: 'P-521' }
};

const SENSITIVE_KEYS = [
  'password', 'passwd', 'pwd', 'secret', 'api_key', 'apikey', 'apiKey', 'token',
  'access_token', 'refresh_token', 'private_key', 'ssn', 'credit_card', 'card_number', 'cvv', 'pin'
];

function escapeHtml(s) {
  return String(s).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
}

/* Small JSON pretty-printer with token colouring. */
function highlightJson(value) {
  const json = JSON.stringify(value, null, 2);
  return escapeHtml(json).replace(
    /("(\\u[a-zA-Z0-9]{4}|\\[^u]|[^\\"])*"(\s*:)?|\b(true|false|null)\b|-?\d+(?:\.\d*)?(?:[eE][+-]?\d+)?)/g,
    (match) => {
      let cls = 'n';
      if (/^"/.test(match)) cls = /:$/.test(match) ? 'k' : 's';
      else if (/true|false|null/.test(match)) cls = 'b';
      return `<span class="${cls}">${match}</span>`;
    }
  );
}

function fmtTime(seconds) {
  const d = new Date(seconds * 1000);
  if (Number.isNaN(d.getTime())) return '—';
  return d.toLocaleString(lang === 'ar' ? 'ar-EG' : 'en-GB', {
    year: 'numeric', month: 'short', day: '2-digit', hour: '2-digit', minute: '2-digit'
  });
}

function relative(seconds) {
  const diff = seconds - Date.now() / 1000;
  const abs = Math.abs(diff);
  const units = lang === 'ar'
    ? [['ثانية', 60], ['دقيقة', 60], ['ساعة', 24], ['يوم', 30], ['شهر', 12], ['سنة', 100]]
    : [['second', 60], ['minute', 60], ['hour', 24], ['day', 30], ['month', 12], ['year', 100]];
  let value = abs;
  let label = lang === 'ar' ? 'ثانية' : 'second';
  for (let i = 0; i < units.length; i++) {
    const [name, next] = units[i];
    label = name;
    if (value < next || i === units.length - 1) break;
    value /= next;
  }
  const rounded = value >= 10 ? Math.round(value) : Math.round(value * 10) / 10;
  const unit = lang === 'ar' ? label : `${label}${rounded === 1 ? '' : 's'}`;
  const amount = `${rounded} ${unit}`;
  return diff >= 0
    ? (lang === 'ar' ? `بعد ${amount}` : `in ${amount}`)
    : (lang === 'ar' ? `قبل ${amount}` : `${amount} ago`);
}

/* -------------------------- i18n -------------------------- */

const STRINGS = {
  en: {
    skip: 'Skip to content',
    title: 'Look inside a JSON Web Token',
    lede: 'Paste a token to decode its header and claims, check the signature against a key, and see which mistakes make it easy to abuse. Everything happens in this tab: nothing is sent anywhere.',
    tokenLabel: 'Token',
    inspect: 'Inspect',
    sample: 'Load a sample',
    clear: 'Clear',
    headerHead: 'Header',
    payloadHead: 'Payload',
    claimsHead: 'Claims',
    claimsHint: 'Registered claims first, then anything custom. A payload is signed, not encrypted: anyone holding the token can read every field.',
    riskHead: 'What is wrong with it',
    riskHint: 'Findings are ordered by how much damage the mistake allows, not by how common it is.',
    verifyHead: 'Verify the signature',
    verifyHint: 'Paste the shared secret for HS256/384/512, or a PEM public key for RS/PS/ES algorithms. The check runs locally with WebCrypto.',
    keyHmac: 'Shared secret (HMAC)',
    keyPem: 'PEM public key',
    verify: 'Verify',
    keyPlaceholder: 'your-256-bit-secret',
    privacyHead: 'Privacy',
    privacyBody: 'No backend, no analytics, no network requests. The token and the key you paste stay in this tab and vanish when you close it. Treat a real token like a password: it is a bearer credential, and anyone who copies it can usually use it.',
    builtBy: 'Built by',
    license: 'MIT licence',
    empty: '—',
    notToken: 'That does not look like a JWT. A signed token has three parts separated by dots.',
    jwe: 'This has five parts, so it is an encrypted token (JWE). This tool reads signed tokens (JWS) only.',
    noPayload: 'No payload part.',
    badJson: (part) => `The ${part} is not valid JSON after base64url decoding.`,
    decoded: (alg) => `Decoded. Algorithm: ${alg}`,
    decodedNone: 'Decoded. No signature on this token.',
    statusUnsigned: 'Unsigned token',
    claimNames: {
      iss: 'Issuer', sub: 'Subject', aud: 'Audience', exp: 'Expires at', nbf: 'Not before',
      iat: 'Issued at', jti: 'Token ID', scope: 'Scope', azp: 'Authorised party'
    },
    claimNotes: {
      exp: (v) => (v * 1000 < Date.now() ? `expired ${relative(v)}` : `valid for ${relative(v).replace(/^in /, '')}`),
      nbf: (v) => (v * 1000 > Date.now() ? `not valid yet, ${relative(v)}` : `active since ${relative(v).replace(/ ago$/, '')} ago`),
      iat: (v) => `issued ${relative(v)}`,
      aud: () => 'who the token is for',
      iss: () => 'who minted it',
      sub: () => 'who it is about',
      jti: () => 'unique id, used for revocation',
      scope: () => 'permissions the token carries'
    },
    customClaim: 'custom claim',
    noClaims: 'No claims in the payload.',
    headerFacts: {
      alg: 'Algorithm',
      typ: 'Type',
      kid: 'Key ID',
      none: 'none (unsigned)'
    },
    risks: {
      algNone: ['critical', 'Algorithm is "none"', 'The token carries no signature. Any server that accepts it takes the claims from whoever sent them, so an attacker can set sub to any user they like.'],
      algMissing: ['critical', 'No algorithm in the header', 'A missing alg field is how algorithm-confusion attacks start. The verifier must pin one algorithm and reject everything else.'],
      algConfusion: ['high', 'Symmetric algorithm with a public key', 'HS256 verifies with a shared secret. If the server also accepts RS256 and its public key is readable, an attacker can sign a token using that public key as the HMAC secret. Pin the algorithm.'],
      keyInjection: ['high', 'Key material in the header', 'The header points at a key URL or embeds a key (jku, x5u, jwk, kid with a URL). If the verifier fetches it, the attacker chooses the key that validates their own token.'],
      noExp: ['medium', 'No expiry claim', 'A token without exp stays valid until the key is rotated. Stolen tokens keep working for as long as the attacker wants.'],
      expired: ['info', 'Token is expired', 'The exp claim is in the past. A correct verifier rejects this token; if it still works somewhere, that service is not checking exp.'],
      longLived: ['medium', 'Long lifetime', 'This token is valid for more than a day. Long-lived access tokens cannot be revoked before they expire, so prefer short-lived access tokens plus refresh tokens.'],
      sensitive: ['high', 'Sensitive-looking fields in the payload', 'The payload is base64url, not encryption. Anyone who sees the token reads these values.'],
      noAud: ['medium', 'No audience claim', 'Without aud, a token minted for one service is accepted by every other service that shares the signing key.'],
      noIss: ['info', 'No issuer claim', 'Without iss, the verifier cannot tell its own tokens from ones signed by a different system with the same key.'],
      noNbf: ['info', 'No not-before claim', 'Nothing limits when the token becomes valid. Usually harmless if exp is short.'],
      large: ['info', 'Large token', 'Over 4 KB. Tokens travel in headers and cookies, and some proxies and browsers drop values that big.'],
      none: ['good', 'No problems found', 'Nothing in the header, claims or lifetime stands out as a known weakness.'],
      jweNote: ['info', 'Encrypted token', 'This is a JWE. Its contents are encrypted, so this tool can only read the header.']
    }
  },
  ar: {
    skip: 'تخطَّ إلى المحتوى',
    title: 'اطّلع على ما داخل JSON Web Token',
    lede: 'الصق التوكن لفك ترميز رأسه وبياناته، والتحقق من التوقيع بمفتاح، ومعرفة الأخطاء التي تسهّل إساءة استخدامه. كل شيء يحدث داخل هذا التبويب: لا يُرسل أي شيء إلى أي مكان.',
    tokenLabel: 'التوكن',
    inspect: 'افحص',
    sample: 'حمّل نموذجًا',
    clear: 'مسح',
    headerHead: 'الرأس (Header)',
    payloadHead: 'الحمولة (Payload)',
    claimsHead: 'البيانات (Claims)',
    claimsHint: 'البيانات المعيارية أولاً ثم أي حقول مخصصة. الحمولة موقّعة لا مشفّرة: أي شخص يملك التوكن يستطيع قراءة كل حقل فيه.',
    riskHead: 'ما الخطأ فيه',
    riskHint: 'النتائج مرتبة حسب حجم الضرر الذي يسمح به الخطأ، لا حسب شيوعه.',
    verifyHead: 'تحقق من التوقيع',
    verifyHint: 'الصق السر المشترك لخوارزميات HS256/384/512، أو مفتاحًا عامًا بصيغة PEM لخوارزميات RS/PS/ES. التحقق يجري محليًا عبر WebCrypto.',
    keyHmac: 'سر مشترك (HMAC)',
    keyPem: 'مفتاح عام PEM',
    verify: 'تحقق',
    keyPlaceholder: 'your-256-bit-secret',
    privacyHead: 'الخصوصية',
    privacyBody: 'بلا خادم وبلا تحليلات وبلا طلبات شبكة. التوكن والمفتاح اللذان تلصقهما يبقيان في هذا التبويب ويختفيان عند إغلاقه. تعامل مع التوكن الحقيقي ككلمة مرور: هو اعتماد حامل، ومن ينسخه يستطيع استخدامه في الغالب.',
    builtBy: 'من تنفيذ',
    license: 'رخصة MIT',
    empty: '—',
    notToken: 'هذا لا يبدو توكن JWT. التوكن الموقّع يتكون من ثلاثة أجزاء تفصلها نقاط.',
    jwe: 'لهذا خمسة أجزاء، أي أنه توكن مشفّر (JWE). هذه الأداة تقرأ التوكنات الموقّعة (JWS) فقط.',
    noPayload: 'لا يوجد جزء حمولة.',
    badJson: (part) => `${part} ليس JSON صالحًا بعد فك ترميز base64url.`,
    decoded: (alg) => `تم الفك. الخوارزمية: ${alg}`,
    decodedNone: 'تم الفك. لا يوجد توقيع على هذا التوكن.',
    statusUnsigned: 'توكن بلا توقيع',
    claimNames: {
      iss: 'المُصدِر', sub: 'الموضوع', aud: 'الجمهور', exp: 'ينتهي في', nbf: 'صالح من',
      iat: 'صدر في', jti: 'معرّف التوكن', scope: 'الصلاحيات', azp: 'الجهة المصرّح لها'
    },
    claimNotes: {
      exp: (v) => (v * 1000 < Date.now() ? `منتهي ${relative(v)}` : `صالح لمدة ${relative(v).replace(/^بعد /, '')}`),
      nbf: (v) => (v * 1000 > Date.now() ? `غير صالح بعد، ${relative(v)}` : `نشط ${relative(v)}`),
      iat: (v) => `صدر ${relative(v)}`,
      aud: () => 'الجهة التي صدر لها',
      iss: () => 'الجهة التي أصدرته',
      sub: () => 'الشخص أو الكيان المعني',
      jti: () => 'معرّف فريد يُستخدم للإلغاء',
      scope: () => 'الصلاحيات التي يحملها'
    },
    customClaim: 'حقل مخصص',
    noClaims: 'لا توجد بيانات في الحمولة.',
    headerFacts: { alg: 'الخوارزمية', typ: 'النوع', kid: 'معرّف المفتاح', none: 'بدون توقيع' },
    risks: {
      algNone: ['critical', 'الخوارزمية "none"', 'التوكن لا يحمل توقيعًا. أي خادم يقبله يأخذ البيانات من أي مُرسِل، فيستطيع المهاجم وضع أي مستخدم في sub.'],
      algMissing: ['critical', 'لا خوارزمية في الرأس', 'غياب alg هو بداية هجمات خلط الخوارزميات. يجب أن يثبّت المتحقق خوارزمية واحدة ويرفض غيرها.'],
      algConfusion: ['high', 'خوارزمية متماثلة مع مفتاح عام', 'HS256 يتحقق بسر مشترك. لو قبل الخادم أيضًا RS256 ومفتاحه العام متاح، يمكن للمهاجم توقيع توكن مستخدمًا المفتاح العام كسر HMAC. ثبّت الخوارزمية.'],
      keyInjection: ['high', 'مادة مفتاح داخل الرأس', 'الرأس يشير إلى رابط مفتاح أو يضمّن مفتاحًا (jku، x5u، jwk). لو جلبه المتحقق فالمفتاح بيد المهاجم.'],
      noExp: ['medium', 'لا يوجد تاريخ انتهاء', 'توكن بلا exp يبقى صالحًا حتى تدوير المفتاح. التوكن المسروق يستمر في العمل كما يشاء المهاجم.'],
      expired: ['info', 'التوكن منتهي', 'exp في الماضي. المتحقق الصحيح يرفضه؛ وإن كان يعمل في مكان ما فهذا الخدمة لا تفحص exp.'],
      longLived: ['medium', 'عمر طويل', 'هذا التوكن صالح أكثر من يوم. توكنات الوصول طويلة العمر لا يمكن إلغاؤها قبل انتهائها، فالأفضل توكنات قصيرة مع refresh token.'],
      sensitive: ['high', 'حقول تبدو حساسة في الحمولة', 'الحمولة base64url وليست تشفيرًا. من يرى التوكن يقرأ هذه القيم.'],
      noAud: ['medium', 'لا يوجد جمهور', 'بدون aud يقبل أي خدمة تشترك في المفتاح توكنًا صدر لخدمة أخرى.'],
      noIss: ['info', 'لا يوجد مُصدِر', 'بدون iss لا يستطيع المتحقق تمييز توكناته من توكنات نظام آخر بنفس المفتاح.'],
      noNbf: ['info', 'لا يوجد بداية صلاحية', 'لا شيء يحدد متى يصبح صالحًا. غالبًا غير ضار إن كان exp قصيرًا.'],
      large: ['info', 'توكن كبير', 'أكبر من 4 كيلوبايت. التوكنات تُرسل في الهيدرز والكوكيز، وبعض الوسائط والمتصفحات تُسقط قيمًا بهذا الحجم.'],
      none: ['good', 'لا مشاكل ظاهرة', 'لا شيء في الرأس أو البيانات أو العمر يبدو ضعفًا معروفًا.'],
      jweNote: ['info', 'توكن مشفّر', 'هذا JWE، محتواه مشفّر، فالأداة تقرأ رأسه فقط.']
    }
  }
};

let lang = 'en';
const t = () => STRINGS[lang];

/* -------------------------- state ------------------------- */

let current = null;

/* ------------------------- analysis ----------------------- */

function analyse(raw) {
  const L = t();
  const token = raw.trim().replace(/\s+/g, '');
  if (!token) return { error: L.empty };

  const parts = token.split('.');
  if (parts.length === 5) return { error: L.jwe, jwe: true };
  if (parts.length < 2) return { error: L.notToken };

  let header, payload;
  try {
    header = JSON.parse(b64urlToString(parts[0]));
  } catch (e) {
    return { error: L.badJson('header') };
  }

  const hasPayload = parts.length >= 2 && parts[1].length > 0;
  if (hasPayload) {
    try {
      payload = JSON.parse(b64urlToString(parts[1]));
    } catch (e) {
      return { error: L.badJson('payload') };
    }
  }

  const signature = parts[2] || '';
  return { token, parts, header, payload, signature, signed: signature.length > 0 };
}

function buildRisks(header, payload, token) {
  const R = t().risks;
  const out = [];
  const alg = header && header.alg;

  if (alg === 'none' || alg === 'None' || alg === 'NONE') out.push(R.algNone);
  else if (!alg) out.push(R.algMissing);
  else if (/^HS/.test(alg) && (header.jku || header.x5u || header.jwk)) out.push(R.algConfusion);
  if (header && (header.jku || header.x5u || header.jwk)) out.push(R.keyInjection);

  const now = Date.now() / 1000;
  const hasExp = payload && typeof payload.exp === 'number';
  if (!hasExp) out.push(R.noExp);
  else if (payload.exp < now) out.push(R.expired);
  else if (payload.exp - (typeof payload.iat === 'number' ? payload.iat : now) > 86400) out.push(R.longLived);

  if (payload) {
    const hits = Object.keys(payload).filter((k) => SENSITIVE_KEYS.some((s) => k.toLowerCase() === s.toLowerCase()));
    if (hits.length) out.push([R.sensitive[0], R.sensitive[1], `${R.sensitive[2]} (${hits.join(', ')})`]);
    if (payload.aud === undefined) out.push(R.noAud);
    if (payload.iss === undefined) out.push(R.noIss);
    if (payload.nbf === undefined) out.push(R.noNbf);
  }

  if (token.length > 4096) out.push(R.large);
  if (!out.length) out.push(R.none);
  return out;
}

/* -------------------------- render ------------------------ */

function renderEmpty() {
  const L = t();
  $('headerJson').textContent = L.empty;
  $('payloadJson').textContent = L.empty;
  $('headerFacts').innerHTML = '';
  $('claimsBody').innerHTML = `<tr><td colspan="3" class="empty">${L.noClaims}</td></tr>`;
  $('risks').innerHTML = '';
  $('status').textContent = '';
  $('status').className = 'status';
  $('verifyResult').textContent = '';
  $('verifyResult').className = 'status';
}

function render() {
  const L = t();
  const result = analyse($('token').value);
  current = result;

  if (result.error) {
    renderEmpty();
    $('status').textContent = result.error;
    $('status').className = 'status bad';
    return;
  }

  const { header, payload, signed } = result;

  $('headerJson').innerHTML = highlightJson(header);
  $('payloadJson').innerHTML = payload ? highlightJson(payload) : `<span class="n">${L.noPayload}</span>`;

  const facts = [];
  if (header.alg !== undefined) {
    facts.push(`<li><b>${L.headerFacts.alg}</b>: ${escapeHtml(header.alg === 'none' ? L.headerFacts.none : header.alg)}</li>`);
  }
  if (header.typ) facts.push(`<li><b>${L.headerFacts.typ}</b>: ${escapeHtml(header.typ)}</li>`);
  if (header.kid) facts.push(`<li><b>${L.headerFacts.kid}</b>: ${escapeHtml(header.kid)}</li>`);
  $('headerFacts').innerHTML = facts.join('');

  const rows = [];
  if (payload) {
    const order = ['iss', 'sub', 'aud', 'exp', 'nbf', 'iat', 'jti', 'scope', 'azp'];
    const keys = [...order.filter((k) => k in payload), ...Object.keys(payload).filter((k) => !order.includes(k))];
    for (const key of keys) {
      const value = payload[key];
      const shown = typeof value === 'object' ? JSON.stringify(value) : String(value);
      const name = L.claimNames[key] || L.customClaim;
      let note = '';
      if (['exp', 'nbf', 'iat'].includes(key) && typeof value === 'number') {
        note = `${fmtTime(value)} · ${L.claimNotes[key](value)}`;
      } else if (L.claimNotes[key]) {
        note = L.claimNotes[key](value);
      }
      rows.push(`<tr><td>${escapeHtml(key)}</td><td><b>${escapeHtml(shown)}</b><br><span class="muted">${escapeHtml(name)}</span></td><td>${escapeHtml(note)}</td></tr>`);
    }
  }
  $('claimsBody').innerHTML = rows.length ? rows.join('') : `<tr><td colspan="3" class="empty">${L.noClaims}</td></tr>`;

  $('risks').innerHTML = buildRisks(header, payload, result.token)
    .map(([sev, title, detail]) => `<li><span class="badge ${sev}">${sev}</span><span><span class="t">${escapeHtml(title)}</span><span class="d">${escapeHtml(detail)}</span></span></li>`)
    .join('');

  $('status').textContent = signed && header.alg !== 'none' ? L.decoded(header.alg || '?') : L.decodedNone;
  $('status').className = 'status';
  $('verifyResult').textContent = '';
  $('verifyResult').className = 'status';
}

/* ------------------------ verification -------------------- */

async function verify() {
  const L = t();
  const out = $('verifyResult');
  if (!current || !current.parts) {
    out.textContent = L.notToken;
    out.className = 'status bad';
    return;
  }

  const alg = current.header.alg;
  const info = ALG_INFO[alg];
  if (!info) {
    out.textContent = `Unsupported algorithm: ${alg}`;
    out.className = 'status bad';
    return;
  }

  const keyText = $('key').value;
  if (!keyText.trim()) {
    out.textContent = lang === 'ar' ? 'أدخل مفتاحًا أولاً.' : 'Enter a key first.';
    out.className = 'status bad';
    return;
  }

  const data = new TextEncoder().encode(`${current.parts[0]}.${current.parts[1]}`);
  const sig = b64urlToBytes(current.parts[2] || '');
  const mode = $('keyType').value;

  try {
    let key;
    if (info.family === 'HMAC') {
      if (mode === 'pem') {
        out.textContent = lang === 'ar' ? 'خوارزمية متماثلة تحتاج السر المشترك، لا مفتاح PEM.' : 'A symmetric algorithm needs the shared secret, not a PEM key.';
        out.className = 'status bad';
        return;
      }
      key = await crypto.subtle.importKey('raw', new TextEncoder().encode(keyText), { name: 'HMAC', hash: info.hash }, false, ['verify']);
    } else {
      if (mode === 'hmac') {
        out.textContent = lang === 'ar' ? 'هذه الخوارزمية تحتاج مفتاحًا عامًا بصيغة PEM.' : 'This algorithm needs a PEM public key.';
        out.className = 'status bad';
        return;
      }
      const algo = info.family === 'ECDSA'
        ? { name: 'ECDSA', namedCurve: info.namedCurve }
        : { name: info.family, hash: info.hash };
      key = await crypto.subtle.importKey('spki', pemToArrayBuffer(keyText), algo, false, ['verify']);
    }

    const params = info.family === 'HMAC'
      ? { name: 'HMAC' }
      : info.family === 'ECDSA'
        ? { name: 'ECDSA', hash: info.hash }
        : info.family === 'RSA-PSS'
          ? { name: 'RSA-PSS', saltLength: info.saltLength }
          : { name: 'RSASSA-PKCS1-v1_5' };

    const ok = await crypto.subtle.verify(params, key, sig, data);
    out.textContent = ok
      ? (lang === 'ar' ? 'التوقيع صحيح بهذا المفتاح.' : 'Signature is valid for this key.')
      : (lang === 'ar' ? 'التوقيع غير صحيح. المفتاح مختلف أو البيانات تغيّرت.' : 'Signature is not valid. Wrong key, or the token was altered.');
    out.className = ok ? 'status ok' : 'status bad';
  } catch (e) {
    out.textContent = (lang === 'ar' ? 'تعذّر استخدام المفتاح: ' : 'Could not use that key: ') + (e && e.message ? e.message : e);
    out.className = 'status bad';
  }
}

/* --------------------------- samples ---------------------- */

async function signHS256(headerObj, payloadObj, secret) {
  const enc = new TextEncoder();
  const h = bytesToB64url(enc.encode(JSON.stringify(headerObj)));
  const p = bytesToB64url(enc.encode(JSON.stringify(payloadObj)));
  const key = await crypto.subtle.importKey('raw', enc.encode(secret), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  const sig = await crypto.subtle.sign('HMAC', key, enc.encode(`${h}.${p}`));
  return `${h}.${p}.${bytesToB64url(new Uint8Array(sig))}`;
}

async function loadSample() {
  const now = Math.floor(Date.now() / 1000);
  const sample = await signHS256(
    { alg: 'HS256', typ: 'JWT' },
    {
      sub: '1042',
      name: 'Zeyad Mohamed',
      role: 'student',
      iss: 'https://auth.example.test',
      aud: 'https://api.example.test',
      iat: now - 300,
      exp: now + 3600,
      jti: 'b1f0c1a2-77aa-4d9e-9d3e-2f6a1c0b9d11'
    },
    'hunter2'
  );
  $('token').value = sample;
  $('keyType').value = 'hmac';
  $('key').value = 'hunter2';
  render();
  $('verifyResult').textContent = lang === 'ar'
    ? 'نموذج موقّع بالسر hunter2: اضغط تحقق لترى النتيجة.'
    : 'Sample signed with the secret hunter2. Press Verify to check it.';
  $('verifyResult').className = 'status';
}

/* --------------------------- wiring ----------------------- */

$('inspectBtn').addEventListener('click', render);
$('token').addEventListener('input', render);
$('clearBtn').addEventListener('click', () => {
  $('token').value = '';
  $('key').value = '';
  renderEmpty();
  $('token').focus();
});
$('sampleBtn').addEventListener('click', loadSample);
$('verifyBtn').addEventListener('click', verify);

function applyLang(next) {
  lang = next;
  const L = t();
  document.documentElement.lang = lang;
  document.documentElement.dir = lang === 'ar' ? 'rtl' : 'ltr';
  document.querySelectorAll('[data-i18n]').forEach((node) => {
    const key = node.dataset.i18n;
    if (typeof L[key] === 'string') node.textContent = L[key];
  });
  document.querySelectorAll('[data-i18n-placeholder]').forEach((node) => {
    const key = node.dataset.i18nPlaceholder;
    if (typeof L[key] === 'string') node.placeholder = L[key];
  });
  $('langBtn').textContent = lang === 'ar' ? 'English' : 'العربية';
  render();
}

$('langBtn').addEventListener('click', () => applyLang(lang === 'en' ? 'ar' : 'en'));

renderEmpty();
