(function () {
  'use strict';

  var CLOSING_MAP = {
    syd: { target: 'sin', scope: 'CROSS-BORDER', label: 'AU -> SG (Cross-border residency check)' },
    yyz: { target: 'iad', scope: 'CROSS-BORDER', label: 'CA -> US (Cross-border residency check)' },
    gru: { target: 'sjc', scope: 'CROSS-BORDER', label: 'BR -> US (Cross-border residency check)' },
    jnb: { target: 'fra', scope: 'CROSS-BORDER', label: 'ZA -> DE/EU (Cross-border residency check)' },
    ams: { target: 'fra', scope: 'INTRA-EU', label: 'NL -> DE (Remains in EU; check single-country rules only)' },
    arn: { target: 'fra', scope: 'INTRA-EU', label: 'SE -> DE (Remains in EU; check single-country rules only)' },
    cdg: { target: 'fra', scope: 'INTRA-EU', label: 'FR -> DE (Remains in EU; check single-country rules only)' },
    dfw: { target: 'iad', scope: 'US-DOMESTIC', label: 'US domestic -> iad' },
    ord: { target: 'iad', scope: 'US-DOMESTIC', label: 'US domestic -> iad' },
    ewr: { target: 'iad', scope: 'US-DOMESTIC', label: 'US domestic -> iad' },
    lax: { target: 'sjc', scope: 'US-DOMESTIC', label: 'US domestic -> sjc' }
  };

  var SAMPLE_CONFIG = [
    '# Synthetic fly.toml + CI workflow sample',
    'app = "acme-api-prod"',
    'primary_region = "syd"',
    '',
    '[mounts]',
    '  source = "app_data"',
    '  destination = "/data"',
    '',
    '# GitHub Actions / Managed Postgres excerpt',
    '# fly mpg create --name acme-pg --region cdg',
    '# fly deploy --regions yyz,ord,ams --remote-only'
  ].join('\n');

  function escapeHtml(str) {
    return String(str)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  function redactSecrets(line) {
    return String(line || '')
      .replace(/\bFlyV1\s+[A-Za-z0-9._~+/-]{12,}\b/g, 'FlyV1 [REDACTED]')
      .replace(/\bfo1_[A-Za-z0-9._-]{12,}\b/g, 'fo1_[REDACTED]')
      .replace(/\bBearer\s+[A-Za-z0-9._-]{12,}\b/gi, 'Bearer [REDACTED]');
  }

  function scanOneFile(filename, content) {
    var findings = [];
    var lines = String(content || '').split(/\r?\n/);

    for (var i = 0; i < lines.length; i++) {
      var raw = lines[i];
      var lineNum = i + 1;
      var snippet = redactSecrets(raw.trim()).slice(0, 140);

      // 1. Check Managed Postgres mentions (Jan 15, 2027)
      if (/\b(?:fly\s+mpg|managed[-_\s]?postgres|postgres-flex|fly\s+pg)\b/i.test(raw)) {
        findings.push({
          file: filename,
          line: lineNum,
          scope: 'POSTGRES JAN 15',
          title: 'Managed Postgres / PG reference detected',
          snippet: snippet,
          remediation: 'Managed Postgres cluster migrations begin 2027-01-15 (earlier than general workloads on 2027-02-01). Verify cluster region, read-replica proximity, and connection latency.'
        });
      }

      // 2. Check Volume mounts
      if (/^\s*\[\[?mounts\]?\]/i.test(raw) || /\bfly\s+volumes?\b/i.test(raw)) {
        findings.push({
          file: filename,
          line: lineNum,
          scope: 'VOLUME',
          title: 'Persistent Volume / [mounts] detected',
          snippet: snippet,
          remediation: 'Fly.io auto-migrates standard workloads, but mounted Volumes require careful verification of snapshot backups, region pinning, and app-to-volume co-location.'
        });
      }

      // 3. Check 11 closing region codes in region-contextual lines
      var looksLikeRegionContext = /(?:primary_region|region|regions|FLY_REGION|--region|-r\b|vol_|ams|arn|cdg|dfw|ewr|gru|jnb|lax|ord|syd|yyz)/i.test(raw);
      if (looksLikeRegionContext) {
        var re = /(?:^|["'=\s,\[\(])(syd|gru|dfw|ord|ewr|yyz|lax|jnb|ams|arn|cdg)(?=$|["'\s,\]\);])/gi;
        var seen = {};
        var m;
        while ((m = re.exec(raw)) !== null) {
          var code = m[1].toLowerCase();
          if (seen[code]) continue;
          seen[code] = true;
          var info = CLOSING_MAP[code];
          if (!info) continue;
          var note = info.scope === 'CROSS-BORDER'
            ? info.label + '. Verify legal/data-residency constraints and latency; standard workloads auto-migrate starting Feb 1 (Managed Postgres Jan 15).'
            : (info.scope === 'INTRA-EU'
              ? info.label + '. Does NOT break EU GDPR residency. Check latency and any single-country rules.'
              : info.label + '. Standard workloads auto-migrate starting Feb 1 (Managed Postgres Jan 15); update hardcoded region configs.');
          findings.push({
            file: filename,
            line: lineNum,
            scope: info.scope,
            title: code + ' -> ' + info.target,
            snippet: snippet,
            remediation: note
          });
        }
      }
    }

    return findings;
  }

  function scanFiles(entries) {
    var findings = [];
    (entries || []).forEach(function (e) {
      findings = findings.concat(scanOneFile(e.name || 'pasted-config', e.content || ''));
    });
    var crossBorder = findings.filter(function (f) { return f.scope === 'CROSS-BORDER'; }).length;
    var intraEu = findings.filter(function (f) { return f.scope === 'INTRA-EU'; }).length;
    var usDomestic = findings.filter(function (f) { return f.scope === 'US-DOMESTIC'; }).length;
    var pgOrVol = findings.filter(function (f) { return f.scope === 'POSTGRES JAN 15' || f.scope === 'VOLUME'; }).length;
    return {
      findings: findings,
      counts: {
        total: findings.length,
        crossBorder: crossBorder,
        intraEu: intraEu,
        usDomestic: usDomestic,
        pgOrVol: pgOrVol
      }
    };
  }

  function patchConfigText(text) {
    var raw = redactSecrets(String(text || ''));
    if (!raw.trim()) return '# Paste fly.toml or config above to preview patched region destinations.';
    return raw.replace(/(primary_region\s*=\s*["'])(syd|gru|dfw|ord|ewr|yyz|lax|jnb|ams|arn|cdg)(["'])/gi, function (_, pre, code, post) {
      return pre + CLOSING_MAP[code.toLowerCase()].target + post;
    }).replace(/(--regions?\s+["']?)([a-z0-9,]+)(["']?)/gi, function (_, pre, list, post) {
      var mapped = list.split(',').map(function (c) {
        var low = c.trim().toLowerCase();
        return CLOSING_MAP[low] ? CLOSING_MAP[low].target : c.trim();
      });
      var uniq = [];
      mapped.forEach(function (x) { if (uniq.indexOf(x) === -1) uniq.push(x); });
      return pre + uniq.join(',') + post;
    });
  }

  function buildMarkdownReport(scanRes, patchedText) {
    var lines = [
      '# FlyExit — Offline Fly.io 2027 Region Consolidation Audit (Redacted)',
      '',
      '- **Generated locally (zero upload)**: ' + new Date().toISOString().slice(0, 10),
      '- **Cross-Border Residency Hits (`syd`/`yyz`/`gru`/`jnb`)**: ' + scanRes.counts.crossBorder,
      '- **Intra-EU Moves (`ams`/`arn`/`cdg` -> `fra`)**: ' + scanRes.counts.intraEu + ' (remains inside EU)',
      '- **US Domestic Moves (`dfw`/`ord`/`ewr` -> `iad`, `lax` -> `sjc`)**: ' + scanRes.counts.usDomestic,
      '- **Managed Postgres (Jan 15) / Volume Flags**: ' + scanRes.counts.pgOrVol,
      '',
      '> Scope note: Fly.io auto-migrates standard workloads (Managed Postgres starts 2027-01-15; remaining workloads start 2027-02-01; expected completion by end of March 2027). Manual review focuses on region-pinned logic, Volumes, latency, and cross-border residency.',
      '',
      '## Suggested Patched Config Preview',
      '```toml',
      patchedText,
      '```',
      '',
      '## Official Primary Source',
      '- https://fly.io/changelog/2027-region-consolidation/'
    ];
    return lines.join('\n');
  }

  function buildIcsCalendar() {
    return [
      'BEGIN:VCALENDAR',
      'VERSION:2.0',
      'PRODID:-//FlyExit//Offline Region Consolidation Pack//EN',
      'CALSCALE:GREGORIAN',
      'BEGIN:VEVENT',
      'UID:flyx-20270115@flyexit.local',
      'DTSTAMP:20261227T000000Z',
      'DTSTART;VALUE=DATE:20270115',
      'DTEND;VALUE=DATE:20270116',
      'SUMMARY:Fly.io Managed Postgres Region Consolidation Begins (17 -> 6)',
      'DESCRIPTION:Managed Postgres clusters in closing regions begin migrating to retained regions (sjc, iad, lhr, fra, sin, nrt).',
      'END:VEVENT',
      'BEGIN:VEVENT',
      'UID:flyx-20270201@flyexit.local',
      'DTSTAMP:20261227T000000Z',
      'DTSTART;VALUE=DATE:20270201',
      'DTEND;VALUE=DATE:20270202',
      'SUMMARY:Fly.io General Workload Region Consolidation Begins (17 -> 6)',
      'DESCRIPTION:Remaining workloads begin migrating from the 11 closing regions to sjc, iad, lhr, fra, sin, and nrt.',
      'END:VEVENT',
      'BEGIN:VEVENT',
      'UID:flyx-20270331@flyexit.local',
      'DTSTAMP:20261227T000000Z',
      'DTSTART;VALUE=DATE:20270331',
      'DTEND;VALUE=DATE:20270401',
      'SUMMARY:Fly.io 2027 Region Consolidation Target Completion',
      'DESCRIPTION:Expected completion of Fly.io 17-to-6 region consolidation no later than end of March 2027.',
      'END:VEVENT',
      'END:VCALENDAR',
      ''
    ].join('\r\n');
  }

  function downloadFile(filename, content, mimeType) {
    var blob = new Blob([content], { type: mimeType });
    var url = URL.createObjectURL(blob);
    var a = document.createElement('a');
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    setTimeout(function () { URL.revokeObjectURL(url); }, 1000);
  }

  function initBrowser() {
    if (typeof document === 'undefined') return;
    var cfg = window.APP_CONFIG || {
      productName: 'FlyExit',
      priceUsd: 19,
      priceProvisional: true,
      proPreunlocked: false,
      checkoutUrl: 'https://soldevtools.sell.app',
      unlockPrefix: 'FLYX-PRO-'
    };
    var aff = window.APP_AFFILIATES || { disclosure: '' };
    var el = function (id) { return document.getElementById(id); };

    var proUnlocked = Boolean(cfg.proPreunlocked);
    var storageKey = 'flyx_pro_unlocked_v1';
    try {
      if (window.localStorage && window.localStorage.getItem(storageKey) === '1') proUnlocked = true;
    } catch (_) {}

    if (el('affiliateDisclosure') && aff.disclosure) el('affiliateDisclosure').textContent = aff.disclosure;
    if (el('checkoutLink') && cfg.checkoutUrl) el('checkoutLink').href = cfg.checkoutUrl;
    if (el('proPriceBadge')) {
      el('proPriceBadge').textContent = 'Pro $' + cfg.priceUsd + ' one-time' + (cfg.priceProvisional ? ' (provisional)' : '');
    }

    function updateProUi() {
      var disabled = !proUnlocked;
      el('btnExportMd').disabled = disabled;
      el('btnExportJson').disabled = disabled;
      el('btnExportIcs').disabled = disabled;
      if (proUnlocked) {
        el('proStatus').textContent = 'Pro Offline Runbook Pack unlocked — redacted .md, .json, and Jan 15 / Feb 1 / Mar 31 .ics exports are ready.';
        if (el('proUnlockRow')) el('proUnlockRow').style.display = 'none';
      } else {
        el('proStatus').textContent = 'Enter unlock code (' + cfg.unlockPrefix + 'XXXX) to enable offline .md, .json, and .ics exports.';
      }
    }

    var uploadedFiles = [];
    var latest = null;

    function render() {
      var entries = uploadedFiles.slice();
      var pasted = el('codeInput').value;
      if (pasted.trim()) entries.unshift({ name: 'pasted-config', content: pasted });
      var scanRes = scanFiles(entries);

      el('scanKpiGrid').innerHTML =
        '<div class="kpi"><div class="label">Cross-Border</div><div class="val ' + (scanRes.counts.crossBorder ? 'danger' : 'ok') + '">' + scanRes.counts.crossBorder + '</div><div class="sub">syd, yyz, gru, jnb</div></div>' +
        '<div class="kpi"><div class="label">Intra-EU (&rarr; fra)</div><div class="val info">' + scanRes.counts.intraEu + '</div><div class="sub">ams, arn, cdg (stays in EU)</div></div>' +
        '<div class="kpi"><div class="label">US Domestic</div><div class="val ' + (scanRes.counts.usDomestic ? 'warn' : 'ok') + '">' + scanRes.counts.usDomestic + '</div><div class="sub">dfw/ord/ewr &rarr; iad, lax &rarr; sjc</div></div>' +
        '<div class="kpi"><div class="label">Postgres / Volumes</div><div class="val ' + (scanRes.counts.pgOrVol ? 'warn' : 'ok') + '">' + scanRes.counts.pgOrVol + '</div><div class="sub">Jan 15 PG &amp; [mounts]</div></div>';

      if (!entries.length) {
        el('findingsBody').innerHTML = '<tr><td colspan="5" class="muted">Paste configs or click "Load Sample fly.toml + CI" to run the offline scan.</td></tr>';
      } else if (!scanRes.findings.length) {
        el('findingsBody').innerHTML = '<tr><td colspan="5" class="muted">Clean scan — 0 closing Fly.io region codes found (retained regions: sjc, iad, lhr, fra, sin, nrt).</td></tr>';
      } else {
        el('findingsBody').innerHTML = scanRes.findings.map(function (f) {
          var pill = f.scope === 'CROSS-BORDER' || f.scope === 'POSTGRES JAN 15' ? 'billable' : (f.scope === 'INTRA-EU' ? 'free' : 'batch');
          return '<tr>' +
            '<td class="mono">' + escapeHtml(f.file) + ':' + f.line + '</td>' +
            '<td><span class="pill ' + pill + '">' + escapeHtml(f.scope) + '</span></td>' +
            '<td><strong>' + escapeHtml(f.title) + '</strong></td>' +
            '<td class="mono">' + escapeHtml(f.snippet) + '</td>' +
            '<td>' + escapeHtml(f.remediation) + '</td>' +
          '</tr>';
        }).join('');
      }

      var patched = patchConfigText(pasted);
      el('patchedPreview').textContent = patched;
      latest = { scan: scanRes, patched: patched };
    }

    el('codeInput').addEventListener('input', render);
    el('btnLoadSample').addEventListener('click', function () {
      el('codeInput').value = SAMPLE_CONFIG;
      render();
    });
    el('btnClearFiles').addEventListener('click', function () {
      el('codeInput').value = '';
      uploadedFiles = [];
      el('fileStatus').textContent = '';
      render();
    });
    el('fileInput').addEventListener('change', function (e) {
      var files = Array.prototype.slice.call(e.target.files || []);
      if (!files.length) return;
      uploadedFiles = [];
      var left = files.length;
      files.forEach(function (file) {
        var r = new FileReader();
        r.onload = function () {
          uploadedFiles.push({ name: file.name, content: String(r.result || '') });
          left--;
          if (left === 0) {
            el('fileStatus').textContent = 'Loaded ' + uploadedFiles.length + ' local file(s) (zero upload).';
            render();
          }
        };
        r.readAsText(file);
      });
    });

    el('btnUnlockPro').addEventListener('click', function () {
      var val = (el('unlockCode').value || '').trim().toUpperCase();
      var prefix = (cfg.unlockPrefix || 'FLYX-PRO-').toUpperCase();
      if (val.startsWith(prefix) && val.length >= prefix.length + 4) {
        proUnlocked = true;
        try { if (window.localStorage) window.localStorage.setItem(storageKey, '1'); } catch (_) {}
        updateProUi();
      } else {
        el('proStatus').textContent = 'Invalid code format. Expected ' + prefix + 'XXXX.';
      }
    });

    el('btnExportMd').addEventListener('click', function () {
      if (!proUnlocked || !latest) return;
      downloadFile('flyexit-runbook.md', buildMarkdownReport(latest.scan, latest.patched), 'text/markdown;charset=utf-8');
    });
    el('btnExportJson').addEventListener('click', function () {
      if (!proUnlocked || !latest) return;
      downloadFile('flyexit-audit.json', JSON.stringify(latest.scan, null, 2), 'application/json;charset=utf-8');
    });
    el('btnExportIcs').addEventListener('click', function () {
      if (!proUnlocked) return;
      downloadFile('flyio-2027-consolidation.ics', buildIcsCalendar(), 'text/calendar;charset=utf-8');
    });

    updateProUi();
    render();
  }

  if (typeof module !== 'undefined' && module.exports) {
    module.exports = {
      CLOSING_MAP: CLOSING_MAP,
      redactSecrets: redactSecrets,
      scanFiles: scanFiles,
      patchConfigText: patchConfigText,
      buildMarkdownReport: buildMarkdownReport,
      buildIcsCalendar: buildIcsCalendar
    };
  } else {
    initBrowser();
  }
})();
