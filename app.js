/* DepScope — scanner de dépendances vulnérables (OSV.dev)
 * Tout tourne dans le navigateur : parsing local, puis requêtes vers l'API publique OSV.
 */
'use strict';

const OSV_BATCH = 'https://api.osv.dev/v1/querybatch';
const OSV_VULN = 'https://api.osv.dev/v1/vulns/';
const SEV_ORDER = ['NONE', 'LOW', 'MEDIUM', 'HIGH', 'CRITICAL'];
const SEV_FR = { CRITICAL: 'Critique', HIGH: 'Élevée', MEDIUM: 'Moyenne', LOW: 'Faible', NONE: 'Inconnue' };
const FORMAT_LABEL = {
  'npm': 'npm · package.json',
  'npm-lock': 'npm · package-lock.json',
  'pypi': 'PyPI · requirements.txt',
  'composer': 'Packagist · composer.json',
  'maven': 'Maven · pom.xml',
};

/* ================================================================
 * 1. Détection du format et parsing
 * ================================================================ */

function detectFormat(text, filename = '') {
  const f = filename.toLowerCase();
  const t = text.trim();
  if (!t) return null;
  if (f.endsWith('.xml') || /^<\?xml|<project[\s>]/.test(t)) return 'maven';
  if (f.endsWith('.txt')) return 'pypi';
  if (t.startsWith('{')) {
    let j;
    try { j = JSON.parse(t); } catch { return 'invalid-json'; }
    if (j.lockfileVersion) return 'npm-lock';
    if (j.require || j['require-dev']) return 'composer';
    return 'npm';
  }
  return 'pypi';
}

// Extrait une version exploitable d'une contrainte ("^4.17.15" -> 4.17.15)
function cleanVersion(spec) {
  if (!spec || typeof spec !== 'string') return { version: null, exact: false };
  const s = spec.split('||')[0].trim();
  const m = s.match(/\d+(?:\.\d+)*(?:-[0-9A-Za-z.]+)?/);
  if (!m) return { version: null, exact: false };
  const bare = s.replace(/^(==|=|v)/, '').trim();
  return { version: m[0], exact: bare === m[0] };
}

function pkgEntry(name, ecosystem, spec, parsed, note) {
  return { name, ecosystem, spec, version: parsed.version, exact: parsed.exact, note: note || null };
}

function parseNpm(j) {
  const out = [];
  for (const field of ['dependencies', 'devDependencies', 'optionalDependencies']) {
    for (const [name, spec] of Object.entries(j[field] || {})) {
      if (/^(file:|link:|workspace:|git|https?:|github:|npm:)/.test(spec) || spec.includes('/') && !/^\d/.test(spec)) {
        out.push(pkgEntry(name, 'npm', spec, { version: null }, 'source hors registre npm'));
        continue;
      }
      const p = cleanVersion(spec);
      out.push(pkgEntry(name, 'npm', spec, p, p.version ? null : 'version non exploitable'));
    }
  }
  return out;
}

function parseNpmLock(j) {
  const seen = new Map();
  if (j.packages) {
    for (const [key, val] of Object.entries(j.packages)) {
      if (!key || val.link || !val.version) continue;
      const name = val.name || key.split('node_modules/').pop();
      seen.set(name + '@' + val.version, pkgEntry(name, 'npm', val.version, { version: val.version, exact: true }));
    }
  } else if (j.dependencies) {
    // lockfile v1 : arbre récursif
    (function walk(deps) {
      for (const [name, val] of Object.entries(deps)) {
        if (val.version && /^\d/.test(val.version)) {
          seen.set(name + '@' + val.version, pkgEntry(name, 'npm', val.version, { version: val.version, exact: true }));
        }
        if (val.dependencies) walk(val.dependencies);
      }
    })(j.dependencies);
  }
  return [...seen.values()];
}

// PEP 503 : les noms PyPI sont insensibles à la casse et à -_.
function normalizePypi(name) {
  return name.toLowerCase().replace(/[-_.]+/g, '-');
}

function parsePypi(text) {
  const out = [];
  for (const raw of text.split(/\r?\n/)) {
    let line = raw.replace(/\s+#.*$/, '').replace(/^#.*/, '').trim();
    if (!line || line.startsWith('-') || /^(git\+|https?:|\.|\/)/.test(line)) continue;
    line = line.split(';')[0].trim(); // marqueurs d'environnement
    const m = line.match(/^([A-Za-z0-9][A-Za-z0-9._-]*)(\[[^\]]*\])?\s*(===|==|~=|>=|<=|!=|>|<)?\s*([^\s,]+)?/);
    if (!m) continue;
    const name = normalizePypi(m[1]);
    const op = m[3];
    const ver = m[4];
    if (!ver) {
      out.push(pkgEntry(name, 'PyPI', '', { version: null }, 'version non précisée'));
      continue;
    }
    const version = ver.replace(/\.\*$/, '');
    out.push(pkgEntry(name, 'PyPI', (op || '') + ver, { version, exact: op === '==' || op === '===' }));
  }
  return out;
}

function parseComposer(j) {
  const out = [];
  for (const field of ['require', 'require-dev']) {
    for (const [name, spec] of Object.entries(j[field] || {})) {
      if (!name.includes('/')) continue; // php, ext-*, lib-*
      const p = cleanVersion(spec);
      out.push(pkgEntry(name, 'Packagist', spec, p, p.version ? null : 'version non exploitable'));
    }
  }
  return out;
}

function parseMaven(text) {
  const xml = text.replace(/<!--[\s\S]*?-->/g, '');
  const props = {};
  const pm = xml.match(/<properties>([\s\S]*?)<\/properties>/);
  if (pm) {
    for (const m of pm[1].matchAll(/<([\w.\-]+)>\s*([^<]*?)\s*<\/\1>/g)) props[m[1]] = m[2];
  }
  const projVersion = (xml.replace(/<parent>[\s\S]*?<\/parent>|<dependencies>[\s\S]*<\/dependencies>/g, '')
    .match(/<version>\s*([^<]+?)\s*<\/version>/) || [])[1];
  if (projVersion) props['project.version'] = projVersion;

  const out = [];
  for (const d of xml.matchAll(/<dependency>([\s\S]*?)<\/dependency>/g)) {
    const get = (tag) => {
      const m = d[1].match(new RegExp('<' + tag + '>\\s*([^<]*?)\\s*</' + tag + '>'));
      return m ? m[1] : null;
    };
    const g = get('groupId'), a = get('artifactId');
    let v = get('version');
    if (!g || !a) continue;
    const name = g + ':' + a;
    if (v) v = v.replace(/\$\{([^}]+)\}/g, (all, k) => (k in props ? props[k] : all));
    if (!v || v.includes('${')) {
      out.push(pkgEntry(name, 'Maven', v || '', { version: null }, 'version gérée ailleurs (parent/BOM)'));
      continue;
    }
    const p = cleanVersion(v);
    out.push(pkgEntry(name, 'Maven', v, p, p.version ? null : 'version non exploitable'));
  }
  return out;
}

function parseDeps(text, format) {
  switch (format) {
    case 'npm': return parseNpm(JSON.parse(text));
    case 'npm-lock': return parseNpmLock(JSON.parse(text));
    case 'composer': return parseComposer(JSON.parse(text));
    case 'pypi': return parsePypi(text);
    case 'maven': return parseMaven(text);
    default: return [];
  }
}

/* ================================================================
 * 2. Versions et CVSS
 * ================================================================ */

// Comparaison de versions tolérante (semver, PEP 440 simple, Maven simple)
function compareVersions(a, b) {
  const pa = String(a).replace(/^v/, '').split(/[.\-+_]/);
  const pb = String(b).replace(/^v/, '').split(/[.\-+_]/);
  const n = Math.max(pa.length, pb.length);
  for (let i = 0; i < n; i++) {
    const x = pa[i], y = pb[i];
    if (x === undefined) return /^\d+$/.test(y) ? (Number(y) === 0 ? 0 : -1) : 1; // 1.0 < 1.0.1 ; 1.0 > 1.0-rc1
    if (y === undefined) return /^\d+$/.test(x) ? (Number(x) === 0 ? 0 : 1) : -1;
    const nx = /^\d+$/.test(x), ny = /^\d+$/.test(y);
    if (nx && ny) {
      const d = Number(x) - Number(y);
      if (d !== 0) return d > 0 ? 1 : -1;
    } else if (nx !== ny) {
      return nx ? 1 : -1; // une pré-version (alpha, rc…) est plus petite
    } else if (x !== y) {
      return x < y ? -1 : 1;
    }
  }
  return 0;
}

// Score de base CVSS 3.x calculé à partir du vecteur (spécification FIRST 3.1)
function cvss3Score(vector) {
  const m = {};
  for (const part of String(vector).split('/')) {
    const [k, v] = part.split(':');
    m[k] = v;
  }
  const W = {
    AV: { N: 0.85, A: 0.62, L: 0.55, P: 0.2 },
    AC: { L: 0.77, H: 0.44 },
    UI: { N: 0.85, R: 0.62 },
    CIA: { H: 0.56, L: 0.22, N: 0 },
  };
  const changed = m.S === 'C';
  const PR = { N: 0.85, L: changed ? 0.68 : 0.62, H: changed ? 0.5 : 0.27 };
  const vals = [W.AV[m.AV], W.AC[m.AC], PR[m.PR], W.UI[m.UI], W.CIA[m.C], W.CIA[m.I], W.CIA[m.A]];
  if (vals.some((x) => x === undefined) || !m.S) return null;
  const [av, ac, pr, ui, c, i, a] = vals;

  const roundUp = (x) => {
    const int = Math.round(x * 100000);
    return int % 10000 === 0 ? int / 100000 : (Math.floor(int / 10000) + 1) / 10;
  };
  const iss = 1 - (1 - c) * (1 - i) * (1 - a);
  const impact = changed ? 7.52 * (iss - 0.029) - 3.25 * Math.pow(iss - 0.02, 15) : 6.42 * iss;
  const exploit = 8.22 * av * ac * pr * ui;
  if (impact <= 0) return 0;
  return changed ? roundUp(Math.min(1.08 * (impact + exploit), 10)) : roundUp(Math.min(impact + exploit, 10));
}

function severityFromScore(s) {
  if (s === null || s === undefined) return 'NONE';
  if (s >= 9) return 'CRITICAL';
  if (s >= 7) return 'HIGH';
  if (s >= 4) return 'MEDIUM';
  if (s > 0) return 'LOW';
  return 'NONE';
}

function samePackage(affPkg, pkg) {
  if (!affPkg || affPkg.ecosystem !== pkg.ecosystem) return false;
  const norm = pkg.ecosystem === 'PyPI' ? normalizePypi : (s) => s.toLowerCase();
  return norm(affPkg.name) === norm(pkg.name);
}

// Cherche la version qui corrige la faille pour la version installée
function fixedVersionFor(vuln, pkg) {
  const candidates = [];
  for (const aff of vuln.affected || []) {
    if (!samePackage(aff.package, pkg)) continue;
    for (const range of aff.ranges || []) {
      if (range.type === 'GIT') continue;
      let introduced = '0';
      for (const ev of range.events || []) {
        if (ev.introduced !== undefined) introduced = ev.introduced;
        if (ev.fixed !== undefined) {
          const inRange = (introduced === '0' || compareVersions(pkg.version, introduced) >= 0)
            && compareVersions(pkg.version, ev.fixed) < 0;
          if (inRange) return ev.fixed;
          if (compareVersions(ev.fixed, pkg.version) > 0) candidates.push(ev.fixed);
        }
      }
    }
  }
  candidates.sort(compareVersions);
  return candidates[0] || null;
}

function summarizeVuln(v, pkg) {
  let score = null, vector = null;
  const sources = [...(v.severity || [])];
  for (const aff of v.affected || []) if (samePackage(aff.package, pkg)) sources.push(...(aff.severity || []));
  for (const s of sources) {
    if (s.type === 'CVSS_V3' && score === null) {
      vector = s.score;
      score = cvss3Score(s.score);
    }
  }
  if (!vector) {
    const v4 = sources.find((s) => s.type === 'CVSS_V4');
    if (v4) vector = v4.score;
  }
  let sev = severityFromScore(score);
  if (score === null) {
    const d = String((v.database_specific && v.database_specific.severity) || '').toUpperCase();
    sev = d === 'MODERATE' ? 'MEDIUM' : SEV_ORDER.includes(d) ? d : 'NONE';
  }
  return {
    id: v.id,
    cve: (v.aliases || []).filter((a) => a.startsWith('CVE-')),
    summary: v.summary || (v.details ? v.details.split('\n')[0].slice(0, 200) : 'Pas de résumé disponible.'),
    score,
    severity: sev,
    vector,
    fixed: fixedVersionFor(v, pkg),
    url: 'https://osv.dev/vulnerability/' + encodeURIComponent(v.id),
  };
}

function maxSeverity(list) {
  return list.reduce((acc, s) => (SEV_ORDER.indexOf(s) > SEV_ORDER.indexOf(acc) ? s : acc), 'NONE');
}

function healthScore(counts) {
  const s = Math.max(0, 100 - (counts.CRITICAL * 25 + counts.HIGH * 10 + counts.MEDIUM * 4 + counts.LOW * 1 + counts.NONE * 2));
  const grade = s >= 95 ? 'A' : s >= 80 ? 'B' : s >= 60 ? 'C' : s >= 40 ? 'D' : s >= 20 ? 'E' : 'F';
  return { score: s, grade };
}

/* ================================================================
 * 3. Appels à l'API OSV
 * ================================================================ */

async function postBatch(body) {
  try {
    return await fetch(OSV_BATCH, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body });
  } catch (e) {
    // Repli sans en-tête personnalisé (requête « simple », sans preflight CORS)
    return fetch(OSV_BATCH, { method: 'POST', body });
  }
}

async function queryOsv(pkgs, onProgress) {
  const ids = [];
  const CHUNK = 500;
  for (let i = 0; i < pkgs.length; i += CHUNK) {
    const chunk = pkgs.slice(i, i + CHUNK);
    const body = JSON.stringify({
      queries: chunk.map((p) => ({ package: { name: p.name, ecosystem: p.ecosystem }, version: p.version })),
    });
    const res = await postBatch(body);
    if (!res.ok) throw new Error('OSV a répondu ' + res.status);
    const data = await res.json();
    for (const r of data.results || []) ids.push((r.vulns || []).map((v) => v.id));
    onProgress(Math.min(i + CHUNK, pkgs.length), pkgs.length);
  }
  return ids;
}

async function fetchVulnDetails(allIds, onProgress) {
  const unique = [...new Set(allIds)];
  const details = new Map();
  let done = 0;
  const queue = [...unique];
  async function worker() {
    while (queue.length) {
      const id = queue.shift();
      try {
        const r = await fetch(OSV_VULN + encodeURIComponent(id));
        details.set(id, r.ok ? await r.json() : { id });
      } catch {
        details.set(id, { id });
      }
      onProgress(++done, unique.length);
    }
  }
  await Promise.all(Array.from({ length: Math.min(8, unique.length) }, worker));
  return details;
}

async function scan(text, format, onStatus) {
  const all = parseDeps(text, format);
  const queryable = all.filter((p) => p.version);
  const skipped = all.filter((p) => !p.version);
  if (!queryable.length) throw new Error('Aucune dépendance avec une version exploitable.');

  onStatus(`Interrogation d'OSV pour ${queryable.length} paquet(s)…`, 0.1);
  const idsPerPkg = await queryOsv(queryable, (d, t) => onStatus(`Interrogation d'OSV… ${d}/${t}`, 0.1 + 0.3 * d / t));

  const flat = idsPerPkg.flat();
  let details = new Map();
  if (flat.length) {
    details = await fetchVulnDetails(flat, (d, t) => onStatus(`Récupération des fiches de vulnérabilité… ${d}/${t}`, 0.4 + 0.6 * d / t));
  }

  const packages = queryable.map((p, idx) => {
    const vulns = idsPerPkg[idx]
      .map((id) => summarizeVuln(details.get(id) || { id }, p))
      .sort((a, b) => SEV_ORDER.indexOf(b.severity) - SEV_ORDER.indexOf(a.severity));
    const fixes = vulns.map((v) => v.fixed);
    const allFixed = fixes.length && fixes.every(Boolean);
    const recommended = fixes.filter(Boolean).sort(compareVersions).pop() || null;
    return {
      ...p,
      vulns,
      worst: maxSeverity(vulns.map((v) => v.severity)),
      recommended,
      partialFix: vulns.length > 0 && !allFixed,
    };
  });

  const counts = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, NONE: 0 };
  for (const p of packages) for (const v of p.vulns) counts[v.severity]++;

  return { format, date: new Date().toISOString(), packages, skipped, counts, health: healthScore(counts) };
}

/* ================================================================
 * 4. Exports
 * ================================================================ */

function toMarkdown(report) {
  const vuln = report.packages.filter((p) => p.vulns.length);
  const c = report.counts;
  let md = `# Rapport DepScope\n\n`;
  md += `- **Date :** ${new Date(report.date).toLocaleString('fr-FR')}\n`;
  md += `- **Format :** ${FORMAT_LABEL[report.format] || report.format}\n`;
  md += `- **Paquets analysés :** ${report.packages.length}\n`;
  md += `- **Score de santé :** ${report.health.score}/100 (note ${report.health.grade})\n`;
  md += `- **Vulnérabilités :** ${c.CRITICAL} critiques, ${c.HIGH} élevées, ${c.MEDIUM} moyennes, ${c.LOW} faibles, ${c.NONE} non notées\n\n`;
  if (!vuln.length) return md + '✅ Aucune vulnérabilité connue trouvée.\n';

  md += `## Paquets vulnérables\n\n| Paquet | Version | Vulnérabilités | Pire sévérité | Version conseillée |\n|---|---|---|---|---|\n`;
  for (const p of vuln) {
    md += `| \`${p.name}\` | ${p.version} | ${p.vulns.length} | ${SEV_FR[p.worst]} | ${p.recommended || '—'}${p.partialFix ? ' (partiel)' : ''} |\n`;
  }
  md += `\n## Détail\n`;
  for (const p of vuln) {
    md += `\n### ${p.name}@${p.version}\n\n`;
    for (const v of p.vulns) {
      const ids = [v.id, ...v.cve].join(', ');
      md += `- **[${SEV_FR[v.severity]}${v.score !== null ? ' · ' + v.score : ''}]** [${ids}](${v.url}) — ${v.summary.replace(/\|/g, '\\|')}`;
      md += v.fixed ? ` → corrigé en \`${v.fixed}\`\n` : ` → pas de correctif connu\n`;
    }
  }
  if (report.skipped.length) {
    md += `\n## Non analysés\n\n` + report.skipped.map((p) => `- \`${p.name}\` : ${p.note}`).join('\n') + '\n';
  }
  return md;
}

function download(filename, content, type) {
  const blob = new Blob([content], { type });
  const a = document.createElement('a');
  a.href = URL.createObjectURL(blob);
  a.download = filename;
  a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 1000);
}

/* ================================================================
 * 5. Démos
 * ================================================================ */

const DEMOS = {
  npm: {
    filename: 'package.json',
    text: JSON.stringify({
      name: 'demo-boutique',
      version: '1.0.0',
      dependencies: {
        express: '4.17.1',
        lodash: '4.17.15',
        axios: '0.21.0',
        minimist: '1.2.0',
        jsonwebtoken: '8.5.1',
        'node-fetch': '2.6.0',
        dayjs: '^1.11.10',
      },
      devDependencies: { handlebars: '4.5.0' },
    }, null, 2),
  },
  pypi: {
    filename: 'requirements.txt',
    text: [
      '# API Flask de démonstration',
      'Flask==0.12',
      'Jinja2==2.10',
      'requests==2.19.0',
      'PyYAML==5.1',
      'Django==2.2.0',
      'urllib3==1.24.1',
      'Pillow==6.0.0',
      'gunicorn>=19.9.0',
    ].join('\n'),
  },
  composer: {
    filename: 'composer.json',
    text: JSON.stringify({
      name: 'demo/site-vitrine',
      require: {
        php: '>=7.4',
        'symfony/http-kernel': '4.4.0',
        'guzzlehttp/guzzle': '7.4.0',
        'twig/twig': '2.14.0',
        'phpmailer/phpmailer': '6.0.0',
      },
      'require-dev': { 'phpunit/phpunit': '^9.5' },
    }, null, 2),
  },
  maven: {
    filename: 'pom.xml',
    text: `<?xml version="1.0" encoding="UTF-8"?>
<project xmlns="http://maven.apache.org/POM/4.0.0">
  <modelVersion>4.0.0</modelVersion>
  <groupId>fr.demo</groupId>
  <artifactId>api-legacy</artifactId>
  <version>1.0.0</version>
  <properties>
    <spring.version>5.3.0</spring.version>
  </properties>
  <dependencies>
    <dependency>
      <groupId>org.apache.logging.log4j</groupId>
      <artifactId>log4j-core</artifactId>
      <version>2.14.1</version>
    </dependency>
    <dependency>
      <groupId>com.fasterxml.jackson.core</groupId>
      <artifactId>jackson-databind</artifactId>
      <version>2.9.8</version>
    </dependency>
    <dependency>
      <groupId>org.springframework</groupId>
      <artifactId>spring-core</artifactId>
      <version>\${spring.version}</version>
    </dependency>
    <dependency>
      <groupId>commons-collections</groupId>
      <artifactId>commons-collections</artifactId>
      <version>3.2.1</version>
    </dependency>
  </dependencies>
</project>`,
  },
};

/* ================================================================
 * 6. Interface
 * ================================================================ */

// Toutes les données venant de l'API ou du fichier passent par esc() avant d'aller dans le DOM
function esc(s) {
  return String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
}

function initUI() {
  const $ = (id) => document.getElementById(id);
  const source = $('source'), detected = $('detected'), scanBtn = $('scan');
  const statusBox = $('status'), statusText = $('status-text'), barFill = $('bar-fill');
  let filename = '';
  let lastReport = null;

  function refreshDetected() {
    const f = detectFormat(source.value, filename);
    detected.className = 'badge' + (!f ? ' muted' : f === 'invalid-json' ? ' error' : '');
    detected.textContent = !f ? 'Aucun fichier' : f === 'invalid-json' ? 'JSON invalide' : FORMAT_LABEL[f];
    return f;
  }

  function setStatus(msg, ratio, isError = false) {
    statusBox.classList.remove('hidden');
    statusBox.classList.toggle('error', isError);
    statusText.textContent = msg;
    barFill.style.width = Math.round((ratio || 0) * 100) + '%';
  }

  function loadText(text, name) {
    source.value = text;
    filename = name || '';
    refreshDetected();
  }

  source.addEventListener('input', () => { filename = ''; refreshDetected(); });

  // Glisser-déposer + sélection de fichier
  const dz = $('dropzone');
  const readFile = (file) => {
    if (!file) return;
    if (file.size > 5 * 1024 * 1024) { setStatus('Fichier trop gros (5 Mo maximum).', 0, true); return; }
    file.text().then((t) => loadText(t, file.name));
  };
  ['dragenter', 'dragover'].forEach((e) => dz.addEventListener(e, (ev) => { ev.preventDefault(); dz.classList.add('over'); }));
  ['dragleave', 'drop'].forEach((e) => dz.addEventListener(e, (ev) => { ev.preventDefault(); dz.classList.remove('over'); }));
  dz.addEventListener('drop', (ev) => readFile(ev.dataTransfer.files[0]));
  $('file').addEventListener('change', (ev) => readFile(ev.target.files[0]));

  document.querySelectorAll('[data-demo]').forEach((b) => b.addEventListener('click', () => {
    const d = DEMOS[b.dataset.demo];
    loadText(d.text, d.filename);
  }));

  scanBtn.addEventListener('click', async () => {
    const format = refreshDetected();
    if (!format) { setStatus('Colle ou dépose un fichier de dépendances.', 0, true); return; }
    if (format === 'invalid-json') { setStatus('Le JSON est invalide : vérifie le fichier.', 0, true); return; }
    scanBtn.disabled = true;
    $('results').classList.add('hidden');
    try {
      lastReport = await scan(source.value, format, (m, r) => setStatus(m, r));
      const n = lastReport.packages.filter((p) => p.vulns.length).length;
      setStatus(`Analyse terminée : ${n} paquet(s) vulnérable(s) sur ${lastReport.packages.length}.`, 1);
      render(lastReport);
    } catch (e) {
      const msg = e instanceof TypeError
        ? "Impossible de joindre api.osv.dev (connexion, bloqueur ou proxy ?)."
        : e.message;
      setStatus('Erreur : ' + msg, 0, true);
    } finally {
      scanBtn.disabled = false;
    }
  });

  $('only-vuln').addEventListener('change', () => lastReport && render(lastReport));
  $('export-md').addEventListener('click', () => lastReport && download('depscope-rapport.md', toMarkdown(lastReport), 'text/markdown'));
  $('export-json').addEventListener('click', () => lastReport && download('depscope-rapport.json', JSON.stringify(lastReport, null, 2), 'application/json'));

  function render(report) {
    $('results').classList.remove('hidden');
    for (const k of ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW']) $('c-' + k).textContent = report.counts[k];
    $('score').textContent = report.health.score + '/100';
    const grade = $('grade');
    grade.textContent = report.health.grade;
    grade.className = 'grade ' + report.health.grade;
    const nv = report.counts.NONE ? ` · ${report.counts.NONE} sans note` : '';
    $('pkg-count').textContent = `${report.packages.length} paquet(s) analysé(s)${nv}`;

    const onlyVuln = $('only-vuln').checked;
    const list = [...report.packages]
      .filter((p) => !onlyVuln || p.vulns.length)
      .sort((a, b) => SEV_ORDER.indexOf(b.worst) - SEV_ORDER.indexOf(a.worst) || b.vulns.length - a.vulns.length || a.name.localeCompare(b.name));

    const rows = list.map((p, i) => {
      const has = p.vulns.length > 0;
      const approx = p.exact ? '' : `<span class="approx" title="Contrainte « ${esc(p.spec)} » : version minimale supposée">≈</span>`;
      const reco = !has ? '<span class="na">—</span>'
        : p.recommended ? `<span class="mono">${esc(p.recommended)}</span>${p.partialFix ? ' <span class="approx" title="Certaines failles n\'ont pas de correctif connu">partiel</span>' : ''}`
        : '<span class="na">aucun correctif</span>';
      let html = `<tr class="pkg${has ? '' : ' safe'}" data-i="${i}">
        <td><span class="caret">${has ? '▸' : ''}</span><span class="mono">${esc(p.name)}</span></td>
        <td class="mono">${esc(p.version)}${approx}</td>
        <td>${has ? p.vulns.length : '<span class="ok">0 ✓</span>'}</td>
        <td>${has ? `<span class="sev ${p.worst}">${SEV_FR[p.worst]}</span>` : '<span class="na">—</span>'}</td>
        <td>${reco}</td>
      </tr>`;
      if (has) {
        html += `<tr class="details hidden" data-for="${i}"><td colspan="5"><ul class="vuln-list">` +
          p.vulns.map((v) => `<li>
            <div class="vuln-head">
              <span class="sev ${v.severity}">${SEV_FR[v.severity]}${v.score !== null ? ' ' + v.score : ''}</span>
              <a class="mono" href="${esc(v.url)}" target="_blank" rel="noopener">${esc(v.id)}</a>
              ${v.cve.map((c) => `<span class="mono">${esc(c)}</span>`).join(' ')}
            </div>
            <p class="vuln-sum">${esc(v.summary)}</p>
            <div class="vuln-meta">${v.fixed ? 'Corrigé en ' + esc(v.fixed) : 'Pas de version corrigée connue'}${v.vector ? ' · ' + esc(v.vector) : ''}</div>
          </li>`).join('') + `</ul></td></tr>`;
      }
      return html;
    }).join('');

    const tbody = $('tbody');
    tbody.innerHTML = rows || '<tr><td colspan="5" class="na">Aucun paquet vulnérable 🎉</td></tr>';
    tbody.querySelectorAll('tr.pkg:not(.safe)').forEach((tr) => tr.addEventListener('click', () => {
      const open = tr.classList.toggle('open');
      tr.querySelector('.caret').textContent = open ? '▾' : '▸';
      tbody.querySelector(`tr[data-for="${tr.dataset.i}"]`).classList.toggle('hidden');
    }));

    $('warnings').textContent = report.skipped.length
      ? 'Non analysés : ' + report.skipped.map((p) => `${p.name} (${p.note})`).join(', ')
      : '';
  }

  loadText(DEMOS.npm.text, DEMOS.npm.filename);
}

if (typeof document !== 'undefined') initUI();
if (typeof module !== 'undefined') {
  module.exports = { detectFormat, cleanVersion, parseDeps, compareVersions, cvss3Score, severityFromScore, fixedVersionFor, summarizeVuln, healthScore, toMarkdown, DEMOS };
}
