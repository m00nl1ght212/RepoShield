#!/usr/bin/env node
// Servidor MCP de RepoShield (stdio, sin dependencias): da al asistente de IA del editor una herramienta,
// reposhield_check, que vuelve a analizar el proyecto después de cada arreglo. Configuración del editor:
//   { "mcpServers": { "reposhield": { "command": "node", "args": ["/ruta/a/RepoShield/tools/mcp.mjs", "--lang", "es"] } } }
// Por stdout solo viajan los mensajes JSON-RPC, uno por línea; los avisos van por stderr.
import readline from 'node:readline';
import { check, formatReport, serious } from './check.mjs';

const TOOL = {
  name: 'reposhield_check',
  description: 'Scan a project for security problems (OWASP Top 10: secrets, injection, XSS, insecure configuration, vulnerable libraries…) with RepoShield, '
    + 'and list what remains, most severe first, with why it matters and how to fix it. Run it again after each fix until no critical or high problem remains.',
  inputSchema: {
    type: 'object',
    properties: {
      target: { type: 'string', description: 'Absolute path of the project folder, a GitHub repository (user/repo or its URL) or a website URL.' },
      types: { type: 'string', description: 'Optional: web, api, mobile or a comma-separated mix, to use the same rules as the RepoShield report.' },
    },
    required: ['target'],
  },
};

const send = (msg) => process.stdout.write(`${JSON.stringify({ jsonrpc: '2.0', ...msg })}\n`);

readline.createInterface({ input: process.stdin }).on('line', async (line) => {
  let m;
  try { m = JSON.parse(line); } catch { return send({ id: null, error: { code: -32700, message: 'Parse error' } }); }
  const reply = (result) => m.id !== undefined && send({ id: m.id, result });
  switch (m.method) {
    case 'initialize':
      return reply({ protocolVersion: m.params?.protocolVersion || '2025-06-18', capabilities: { tools: {} }, serverInfo: { name: 'reposhield', version: '1.0.0' } });
    case 'ping': return reply({});
    case 'tools/list': return reply({ tools: [TOOL] });
    case 'tools/call': {
      const { name, arguments: args = {} } = m.params || {};
      if (name !== TOOL.name) return send({ id: m.id, error: { code: -32602, message: `Unknown tool: ${name}` } });
      if (typeof args.target !== 'string' || !args.target) return reply({ isError: true, content: [{ type: 'text', text: 'target is required: the absolute path of the project folder.' }] });
      try {
        const r = await check(args.target, { types: typeof args.types === 'string' ? args.types : undefined });
        return reply({ content: [{ type: 'text', text: formatReport(r) }], structuredContent: { score: r.summary.score, grade: r.summary.grade, bySev: r.summary.bySev, seriousLeft: serious(r), findings: r.findings.map(({ id, sev, rule, title, file, line, fix }) => ({ id, sev, rule, title, file, line, fix })) } });
      } catch (e) {
        return reply({ isError: true, content: [{ type: 'text', text: `${e.message}${e.hint ? `\n${e.hint}` : ''}` }] });
      }
    }
    default:
      if (m.id !== undefined) send({ id: m.id, error: { code: -32601, message: `Method not found: ${m.method}` } });
  }
});
