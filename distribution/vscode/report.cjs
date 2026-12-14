/* global module */
const levels = ['critical', 'high', 'medium', 'low', 'info'];
module.exports.summarize = (report) => {
  if (report?.tool !== 'pentry' || report.version !== 1 || !Array.isArray(report.findings))
    throw new Error('Expected a Pentry JSON report (version 1).');
  const lines = [`Pentry   /   ${report.findings.length} findings`];
  for (const level of levels) {
    const group = report.findings.filter((f) => f?.severity === level);
    if (!group.length) continue;
    lines.push('', level.toUpperCase() + '  ' + group.length);
    for (const f of group) {
      if (typeof f.title !== 'string' || typeof f.remediation !== 'string')
        throw new Error('Incomplete finding.');
      lines.push('', '  ' + f.title, '  Fix: ' + f.remediation);
    }
  }
  if (report.findings.some((f) => !levels.includes(f?.severity)))
    throw new Error('Unrecognized severity.');
  return lines.join('\n');
};
