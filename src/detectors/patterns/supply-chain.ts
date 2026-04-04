import type { DetectionPattern } from '../../types.js';

export const supplyChainPatterns: DetectionPattern[] = [
  // ── Suspicious npm lifecycle scripts (preinstall/postinstall) ─────────────────
  {
    id: 'supply-chain.suspicious_install_script',
    type: 'supply_chain',
    label: 'Suspicious npm Install Script',
    regex: /["'](?:pre|post)?install["']\s*:\s*["'][^"']*(?:curl|wget|node\s+-e|node\s+--eval|bash\s+-[ic]|sh\s+-[ic]|powershell)[^"']*["']/i,
    severity: 'critical',
    confidence: 0.90,
    contextWords: ['preinstall', 'postinstall', 'scripts', 'npm', 'install', 'package.json'],
    recommendation: 'Suspicious install script found — review for malicious code execution before installing.',
  },

  // ── Wildcard (*) version pinning in package.json ──────────────────────────────
  {
    id: 'supply-chain.wildcard_version',
    type: 'supply_chain',
    label: 'Wildcard Dependency Version',
    regex: /["'][^"']+["']\s*:\s*["']\*["']/,
    severity: 'high',
    confidence: 0.88,
    contextWords: ['dependencies', 'devDependencies', 'package.json', 'version', 'wildcard'],
    recommendation: 'Wildcard (*) version accepts any version including malicious updates. Pin to a specific version.',
  },

  // ── Overly permissive version (>=0.0.0) ──────────────────────────────────────
  {
    id: 'supply-chain.permissive_version',
    type: 'supply_chain',
    label: 'Overly Permissive Dependency Version Range',
    regex: /["'][^"']+["']\s*:\s*["']>=\s*0(?:\.0\.0)?["']/,
    severity: 'high',
    confidence: 0.85,
    contextWords: ['dependencies', 'devDependencies', 'package.json', 'version'],
    recommendation: 'Version range >=0 accepts any version including malicious updates. Pin to a specific version.',
  },

  // ── Git URL dependency (git+http://) ─────────────────────────────────────────
  {
    id: 'supply-chain.git_http_dependency',
    type: 'supply_chain',
    label: 'Git HTTP Dependency in package.json',
    regex: /["'][^"']+["']\s*:\s*["']git\+https?:\/\/[^"']+["']/i,
    severity: 'high',
    confidence: 0.88,
    contextWords: ['dependencies', 'devDependencies', 'package.json', 'git', 'http'],
    recommendation: 'Git HTTP dependencies bypass npm registry integrity checks. Use a published npm package version.',
  },

  // ── Git SSH dependency (git+ssh://) ──────────────────────────────────────────
  {
    id: 'supply-chain.git_ssh_dependency',
    type: 'supply_chain',
    label: 'Git SSH Dependency in package.json',
    regex: /["'][^"']+["']\s*:\s*["']git\+ssh:\/\/[^"']+["']/i,
    severity: 'high',
    confidence: 0.85,
    contextWords: ['dependencies', 'devDependencies', 'package.json', 'git', 'ssh'],
    recommendation: 'Git SSH dependencies bypass npm registry integrity checks. Use a published npm package version.',
  },

  // ── Known typosquatting patterns (common misspellings) ───────────────────────
  {
    id: 'supply-chain.typosquat_lodash',
    type: 'supply_chain',
    label: 'Possible Typosquat: lodash variant',
    regex: /["'](?:lodahs|lodash-|1odash|l0dash|iodash|Iodash)["']/,
    severity: 'critical',
    confidence: 0.88,
    contextWords: ['dependencies', 'devDependencies', 'npm', 'package.json'],
    recommendation: 'Possible typosquat of "lodash" detected. Verify the package name is correct.',
  },

  // ── npm auth token in .npmrc ──────────────────────────────────────────────────
  {
    id: 'supply-chain.npmrc_auth_token',
    type: 'supply_chain',
    label: 'npm Auth Token in .npmrc',
    regex: /_authToken\s*=\s*[^\s\n]{10,}/,
    severity: 'high',
    confidence: 0.90,
    contextWords: ['npmrc', 'authToken', 'registry', 'npm', 'publish', 'token'],
    recommendation: 'npm auth token stored in .npmrc — if committed, attackers can publish packages on your behalf.',
  },
];
