import type { Review, ScanReport } from '../report.js';
import { SEVERITIES, type AcceptRule, type Finding, type SeveritySummary } from '../types.js';
import { headline, notices } from './review.js';
import { styles } from './html-styles.js';

// The report must still be readable when opened locally or with scripts disabled.
const mark = `<svg aria-hidden="true" width="24" height="24" viewBox="0 0 100 100">
  <path fill="#7952f5" d="M5 94 29 36H51L27 94Z"/>
  <path fill="currentColor" d="M16 27 36 6H76C94 6 99 21 92 38L88 47C82 61 72 68 55 68H47L56 47H61Q66 47 68 42L72 32Q74 27 68 27Z"/>
</svg>`;

const paths = {
  passed: 'm5 10 3 3 7-7',
  failed: 'm6.5 6.5 7 7m0-7-7 7',
  incomplete: 'M10 5v6m0 3.5v.5',
  more: 'm7 4 6 6-6 6',
  arrow: 'M5 15 15 5M6 5h9v9',
  sun: 'M10 1v1.5m0 15V19M1 10h1.5m15 0H19M3.6 3.6l1.1 1.1m10.6 10.6 1.1 1.1m0-12.8-1.1 1.1M4.7 15.3l-1.1 1.1M14 10a4 4 0 1 1-8 0 4 4 0 1 1 8 0',
  moon: 'M17.5 12A7.8 7.8 0 0 1 8 2.5a7.8 7.8 0 1 0 9.5 9.5Z',
  print: 'M5 7V2h10v5M5 14H2V7h16v7h-3M5 11h10v7H5z',
};

function icon(name: keyof typeof paths): string {
  return `<svg class="icon ${name}" aria-hidden="true" viewBox="0 0 20 20" fill="none" stroke="currentColor" stroke-width="1.65" stroke-linecap="round" stroke-linejoin="round"><path d="${paths[name]}"/></svg>`;
}

export function htmlReporter(report: ScanReport, summary: SeveritySummary): string {
  const review = report.review();
  const items = report.orderedFindings();
  const target = report.config.target;
  const groups = [
    { key: 'blocking', label: 'Blocking' },
    { key: 'advisory', label: 'Below threshold' },
    { key: 'accepted', label: 'Previously accepted' },
  ] as const;
  let offset = 0;
  const findings = groups
    .map(({ key, label }) => {
      const count = review[key];
      if (!count) return '';
      const rows = items
        .slice(offset, offset + count)
        .map((item, i) =>
          renderFinding(
            item,
            target,
            offset === 0 && i === 0 && key !== 'accepted',
            report.acceptedBy(item),
          ),
        )
        .join('');
      offset += count;
      // On a completed run the headline already names and counts the blockers.
      const lead = key === 'blocking' && review.status === 'failed';
      return `<section class="group${lead ? ' lead' : ''}" aria-label="${label}">
      ${lead ? '' : `<h2>${label}<span>${count}</span></h2>`}
      ${rows}
    </section>`;
    })
    .join('');
  const notes = notices(review)
    .map((text) => `<p class="notice">${esc(text)}</p>`)
    .join('');
  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="referrer" content="no-referrer">
<link rel="icon" href="data:,">
<title>Pentry security report — ${esc(target)}</title>
<style>${styles}</style>
</head>
<body>
<header>
  <div class="wrap bar">
    <strong>${mark}Pentry</strong><span class="crumb">Security report</span>
    <div class="actions" hidden>
      <button id="print" aria-label="Print" title="Print">${icon('print')}<span>Print</span></button>
      <button id="theme" aria-label="Light theme" aria-pressed="false" title="Switch theme">${icon('sun')}${icon('moon')}</button>
    </div>
  </div>
</header>
<main class="wrap">
  <article>
    <div class="status">
      <h1>${icon(review.status)}${headline(review).replace(/\.$/, '')}</h1>
      <code dir="auto">${esc(target)}</code>
      ${notes}
    </div>
    ${findings}
  </article>
  ${runDetails(review, summary, items.length)}
</main>
<script>
  const root = document.documentElement;
  const theme = document.getElementById('theme');
  theme.onclick = () => theme.setAttribute('aria-pressed', root.classList.toggle('light'));
  document.getElementById('print').onclick = () => window.print();
  document.querySelector('.actions').hidden = false;
  let closed = [];
  window.onbeforeprint = () => {
    closed = Array.from(document.querySelectorAll('details:not([open])'));
    closed.forEach(row => row.open = true);
  };
  window.onafterprint = () => closed.forEach(row => row.open = false);
</script>
</body>
</html>
`;
}

function runDetails(review: Review, summary: SeveritySummary, total: number): string {
  const { execution, comparison, threshold, resolved } = review;
  const baseline = {
    none: 'None',
    matched: 'Matched',
    'scope-changed': 'Scope changed',
    legacy: 'Legacy',
    incomplete: 'Incomplete',
  }[comparison];
  const levels = [...SEVERITIES].reverse().filter((s) => summary[s]);
  const bars = levels.map((s) => `<span class="${s}" style="flex:${summary[s]}"></span>`).join('');
  const rows = levels
    .map((s) => `<div><dt><i class="${s}"></i>${capitalize(s)}</dt><dd>${summary[s]}</dd></div>`)
    .join('');
  const resolvedCount =
    resolved === null ? '<dd aria-label="Unavailable">—</dd>' : `<dd>${resolved}</dd>`;
  const distribution =
    levels.length > 1 ? `<div class="distribution" aria-hidden="true">${bars}</div>` : '';
  const severity =
    total > 1
      ? `<section><h2>All findings<span>${total}</span></h2>${distribution}<dl>${rows}</dl></section>`
      : '';
  return `<aside>
    <section>
      <h2>Run details</h2>
      <dl>
        <div><dt>Checks completed</dt><dd>${execution.completed} / ${execution.selected}</dd></div>
        <div><dt>Threshold</dt><dd>${capitalize(threshold)}</dd></div>
        <div><dt>Baseline</dt><dd>${baseline}</dd></div>
        ${comparison !== 'none' ? `<div><dt>Resolved vs baseline</dt>${resolvedCount}</div>` : ''}
      </dl>
    </section>
    ${severity}
  </aside>`;
}

function renderFinding(f: Finding, target: string, open: boolean, accepted?: AcceptRule): string {
  const refs = f.references.map(reference).filter(Boolean);
  const { request, response } = f.evidence ?? {};
  const evidence =
    request && response
      ? `<div class="request"><dt>Request</dt><dd><code>${esc(request.method)} ${esc(request.url)}<span> → </span>${esc(String(response.status))}</code></dd></div>`
      : '';
  const proof = response?.excerpt
    ? `<div><dt>Proof</dt><dd><code class="proof">${esc(response.excerpt)}</code></dd></div>`
    : '';
  const reproduce = f.reproduce
    ? `<div><dt>Reproduce</dt><dd><code class="proof">${esc(f.reproduce)}</code></dd></div>`
    : '';
  return `<details${open ? ' open' : ''}>
    <summary>
      ${icon('more')}<strong>${esc(f.title)}</strong>
      <span class="meta"><code>${esc(f.checkId)}</code><span class="severity"><i class="${esc(f.severity)}"></i>${capitalize(f.severity)}</span></span>
    </summary>
    <div class="detail">
      ${f.description ? `<p>${esc(f.description)}</p>` : ''}
      <dl>
        ${f.target && f.target !== target && f.target !== request?.url ? `<div><dt>Target</dt><dd><code>${esc(f.target)}</code></dd></div>` : ''}
        ${evidence}
        ${proof}
        ${reproduce}
        ${f.remediation ? `<div><dt>Fix</dt><dd>${esc(f.remediation)}</dd></div>` : ''}
        ${accepted ? `<div><dt>Accepted</dt><dd>Until ${esc(accepted.until)}: ${esc(accepted.reason)}</dd></div>` : ''}
        ${refs.length ? `<div><dt>Reference${refs.length === 1 ? '' : 's'}</dt><dd>${refs.join('<br>')}</dd></div>` : ''}
      </dl>
    </div>
  </details>`;
}

function reference(value: string): string {
  let url: URL;
  try {
    url = new URL(value);
  } catch {
    return '';
  }
  if (!['https:', 'http:'].includes(url.protocol)) return '';
  const path = url.pathname.split('/').filter(Boolean);
  const compact = path.length > 2 ? '/…/' + path.at(-1) : url.pathname;
  const label = url.host + (compact === '/' ? '' : compact);
  return `<a href="${esc(url.href)}" title="${esc(url.href)}" rel="noreferrer">${esc(label)}${icon('arrow')}</a>`;
}

function capitalize(text: string): string {
  return esc(text.charAt(0).toUpperCase() + text.slice(1));
}

function esc(text: string): string {
  return text
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}
