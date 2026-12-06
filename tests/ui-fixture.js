// Informe de ejemplo para las pruebas de interfaz (tests/run_ui_tests.py).
// Se construye con las reglas y el resumen reales para que los textos no se desfasen.
import { RULES } from '../js/rules.js';
import { summarize } from '../js/scanner.js';
import { lang, t } from '../js/i18n.js';
import { RULES_EN } from '../js/en/rules.js';

const rule = (id) => {
  const r = RULES.find((x) => x.id === id);
  if (!r) throw new Error(`Regla desconocida en el ejemplo: ${id}`);
  return r;
};

function finding(id, file, line, text, extra = {}) {
  const r = rule(id);
  return {
    rule: r.id, cat: r.cat, api: r.api, mobile: r.mobile, sev: r.sev, conf: r.conf,
    title: r.title, what: r.what, fix: r.fix, ...(lang === 'en' ? RULES_EN[r.id] : {}), file, line, test: false,
    snippet: [{ n: line - 1, text: '  const x = 1;', hit: false }, { n: line, text, hit: true }, { n: line + 1, text: '  return x;', hit: false }],
    url: `https://github.com/demo/repo/blob/abc/${file}#L${line}`, ...extra,
  };
}

/**
 * types: tipos marcados al analizar; profile: tipo detectado por los archivos.
 * Devuelve un informe con hallazgos de varias gravedades, una librería vulnerable,
 * un hallazgo de proyecto y uno ignorado.
 */
export function sampleReport({ types = ['web'], profile = 'web', typesAuto = false, meta = {} } = {}) {
  const findings = [
    finding('secret-aws', 'config/aws.js', 12, 'const k = "AKIA••••••••••••FG";'),
    finding('inj-eval', 'src/a.js', 20, 'eval(req.query.code)'),
    finding('inj-eval', 'src/b.js', 7, 'eval(input)'),
    finding('inj-sql-template', 'src/db/users.js', 41, 'db.query(`SELECT * FROM users WHERE id = ${req.params.id}`)'),
    finding('crypto-http', 'src/api.js', 3, 'const API = "http://api.tienda.com/v1";'),
    { rule: 'repo-no-security-md', cat: 'A06', sev: 'info', conf: 'high', file: null, line: null, test: false,
      title: t('No hay política de seguridad (SECURITY.md)', 'No security policy (SECURITY.md)'), what: t('No hay un documento que explique cómo avisarte de un problema de seguridad.', 'There is no document explaining how to tell you about a security problem.'), fix: [t('Crea un archivo SECURITY.md con un email de contacto.', 'Create a SECURITY.md file with a contact email.')] },
    { rule: 'dep-vulnerable', cat: 'A03', sev: 'high', conf: 'high', file: 'package-lock.json', line: null, test: false,
      title: t('lodash 4.17.15 tiene 2 vulnerabilidades conocidas', 'lodash 4.17.15 has 2 known vulnerabilities'), what: t('Tu proyecto usa lodash 4.17.15.', 'Your project uses lodash 4.17.15.'), fix: [t('Actualiza lodash a la versión 4.17.21 o superior.', 'Update lodash to version 4.17.21 or later.')],
      package: { ecosystem: 'npm', name: 'lodash', version: '4.17.15', direct: true },
      advisories: [
        { id: 'GHSA-35jh-r3h4-6jhm', aliases: ['CVE-2021-23337'], severity: 'high', summary: 'Command Injection in lodash', fixed: '4.17.21', url: 'https://osv.dev/GHSA-35jh-r3h4-6jhm' },
        { id: 'GHSA-p6mc-m468-83gw', aliases: ['CVE-2020-8203'], severity: 'medium', summary: 'Prototype Pollution in lodash', fixed: '4.17.19', url: 'https://osv.dev/GHSA-p6mc-m468-83gw' },
      ] },
  ];
  const suppressed = [{ ...finding('inj-eval', 'scripts/dev.js', 3, 'eval(x)'), suppressed: { by: 'config', reason: 'Script de desarrollo', where: '.reposhield.json (inj-eval · scripts/**)' } }];
  return {
    meta: {
      kind: 'github', target: 'demo/repo', url: 'https://github.com/demo/repo', description: t('Aplicación de ejemplo', 'Sample application'), branch: 'main', sha: 'abcdef1234567',
      scannedFiles: 120, totalFiles: 340, skippedFiles: 220, failedFiles: 0, deps: 85, engine: 'wasm', durationMs: 5400, scannedAt: '2026-11-27T10:00:00Z',
      input: 'demo/repo', langs: { js: 90, json: 10 }, lines: 12000, configFile: '.reposhield.json', configError: null,
      profile: { std: profile, types: [profile] }, types, typesAuto, lang, ...meta,
    },
    findings, suppressed, summary: summarize(findings),
    aside: [{ ...finding('inj-eval', 'tests/test_cli.py', 8, 'eval(src)'), where: 'test' }],
  };
}

/** Guarda el informe como "último análisis" para que la app lo abra al recargar. */
export function storeReport(opts) {
  localStorage.setItem('rs-last', JSON.stringify(sampleReport(opts)));
}
