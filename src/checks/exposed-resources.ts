import type { Check, CheckContext, Finding, Severity } from '../types.js';
import { isRoot, observeRoutes } from './shared.js';

interface SensitiveFile {
  path: string;
  signature: RegExp;
  what: string;
  severity?: Severity;
}

const ENV = /^[A-Z][A-Z0-9_]*=.+/m;
const SQL_DUMP = /^(?:CREATE TABLE|INSERT INTO|-- (?:MySQL|PostgreSQL) (?:dump|database dump))/im;

const SENSITIVE_FILES: SensitiveFile[] = [
  { path: '/.env', signature: ENV, what: 'environment file (.env)' },
  { path: '/.git/config', signature: /\[core\]/, what: 'Git repository config (.git/config)' },
  { path: '/.git/HEAD', signature: /^ref: refs\/heads\//, what: 'Git repository (.git/HEAD)' },
  { path: '/.env.local', signature: ENV, what: 'environment file (.env.local)' },
  { path: '/.env.production', signature: ENV, what: 'environment file (.env.production)' },
  { path: '/.env.development', signature: ENV, what: 'environment file (.env.development)' },
  { path: '/.npmrc', signature: /_authToken\s*=/, what: 'npm config with an auth token (.npmrc)' },
  {
    path: '/.htpasswd',
    signature: /^[^:\s]+:(?:\$apr1\$|\$2[aby]\$|\{SHA\})/m,
    what: 'password file (.htpasswd)',
  },
  {
    path: '/.aws/credentials',
    signature: /aws_access_key_id\s*=/i,
    what: 'AWS credentials file',
    severity: 'critical',
  },
  {
    path: '/.vscode/sftp.json',
    signature: /"(?:password|privateKeyPath)"\s*:/,
    what: 'editor deploy config with credentials (.vscode/sftp.json)',
  },
  { path: '/backup.sql', signature: SQL_DUMP, what: 'database dump (backup.sql)' },
  { path: '/dump.sql', signature: SQL_DUMP, what: 'database dump (dump.sql)' },
  { path: '/database.sql', signature: SQL_DUMP, what: 'database dump (database.sql)' },
  {
    path: '/.DS_Store',
    signature: /Bud1/,
    what: 'macOS folder index (.DS_Store)',
    severity: 'low',
  },
];

const LISTING_SIGNATURE = /<title>\s*(?:Index of|listing directory) \/|Directory listing for \//i;

export const exposedResourcesCheck: Check = {
  id: 'exposed-resources',
  title: 'Exposed resources',
  description:
    'Detects directory listing, and config files, backups and debug endpoints served directly.',
  severity: 'high',
  passive: false,
  async run(ctx: CheckContext): Promise<Finding[]> {
    const findings: Finding[] = [];

    for (const { route, res: root } of await observeRoutes(ctx)) {
      if (!LISTING_SIGNATURE.test(root.body)) continue;
      findings.push(
        ctx.finding({
          key: isRoot(route) ? 'directory-listing' : `directory-listing:${route.path}`,
          title: isRoot(route)
            ? 'Directory listing enabled'
            : `Directory listing enabled: ${route.path}`,
          severity: 'medium',
          description:
            'The server returned an auto-generated directory index, revealing the file structure ' +
            'and potentially sensitive files that were not meant to be browsable.',
          remediation:
            'Disable auto-indexing (e.g. `autoindex off;` in nginx, `Options -Indexes`).',
          references: ['https://owasp.org/www-community/Improper_Access_Control'],
          target: root.evidence.request.url,
          evidence: root.evidence,
          proof: LISTING_SIGNATURE.exec(root.body)?.[0],
        }),
      );
    }

    for (const file of SENSITIVE_FILES) {
      const res = await ctx.http.get(file.path);
      // Match content, not just status, so SPA catch-all routes don't trigger this.
      if (res.status === 200 && file.signature.test(res.body)) {
        findings.push(
          ctx.finding({
            key: file.path,
            title: `Sensitive file exposed: ${file.path}`,
            severity: file.severity ?? 'high',
            description:
              `The ${file.what} is served directly and its content matches what that file ` +
              'normally contains. Files like this leak credentials, source code, internal ' +
              'configuration or the layout of the server.',
            remediation:
              'Remove the file from the web root, block dotfiles, backups and debug endpoints at ' +
              'the web server, and rotate any credentials it contained.',
            references: ['https://cwe.mitre.org/data/definitions/538.html'],
            target: res.evidence.request.url,
            evidence: res.evidence,
            proof: file.signature.exec(res.body)?.[0],
          }),
        );
      }
    }

    return findings;
  },
};
