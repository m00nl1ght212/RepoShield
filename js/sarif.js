// Exportación SARIF 2.1.0, el formato estándar de hallazgos de seguridad. Subido con la acción
// github/codeql-action/upload-sarif, cada hallazgo aparece en la pestaña Security del repositorio
// y como comentario en los pull requests. La usan el botón del informe (app.js) y tools/check.mjs --sarif.
import { whatOf } from './explain.js';

const LEVEL = { critical: 'error', high: 'error', medium: 'warning', low: 'note', info: 'note' };
// GitHub ordena y filtra por esta puntuación (0-10), como la de CVSS
const SCORE = { critical: '9.5', high: '8.0', medium: '5.5', low: '3.0', info: '0.0' };

export function toSarif(report) {
  const rules = new Map();
  const results = [];
  for (const f of report.findings) {
    const ruleId = f.rule === 'dep-vulnerable' ? `dep-vulnerable/${f.package.name}` : f.rule;
    if (!rules.has(ruleId)) {
      rules.set(ruleId, {
        id: ruleId,
        name: f.title,
        shortDescription: { text: f.title },
        fullDescription: { text: whatOf(f) || f.title },
        help: { text: (f.fix || []).join('\n'), markdown: (f.fix || []).map((s, i) => `${i + 1}. ${s}`).join('\n') },
        defaultConfiguration: { level: LEVEL[f.sev] },
        properties: { tags: ['security', f.cat].filter(Boolean), 'security-severity': SCORE[f.sev], precision: f.conf === 'low' ? 'low' : f.conf === 'high' ? 'high' : 'medium' },
      });
    }
    const result = { ruleId, level: LEVEL[f.sev], message: { text: `${f.title}. ${whatOf(f)}`.trim() } };
    // Lo que no tiene archivo (todo el repositorio, una web) va sin ubicación: SARIF lo permite,
    // aunque GitHub solo muestra en el código los que la tienen
    if (f.file && !/^https?:\/\//.test(f.file)) {
      result.locations = [{ physicalLocation: { artifactLocation: { uri: f.file, uriBaseId: '%SRCROOT%' }, ...(f.line ? { region: { startLine: f.line } } : {}) } }];
    }
    results.push(result);
  }
  return {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [{
      tool: { driver: { name: 'RepoShield', informationUri: 'https://owasp.org/Top10/', rules: [...rules.values()] } },
      ...(report.meta.sha ? { versionControlProvenance: [{ repositoryUri: report.meta.url || report.meta.target, revisionId: report.meta.sha, branch: report.meta.branch || undefined }] } : {}),
      results,
    }],
  };
}
