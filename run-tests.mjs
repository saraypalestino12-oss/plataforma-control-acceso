// Ejecuta el plan de pruebas en Node:
//   node tests/run-tests.mjs          resultados en la terminal
//   node tests/run-tests.mjs --json   además, tests/resultados.json
//   node tests/run-tests.mjs --md     además, docs/PLAN_DE_PRUEBAS.md (tabla completa, Parte 10)
import { runCases, PARTS, FIXED_NOW } from '../js/tests/cases.js';
import { sha256 } from '../js/core/util.js';
import { createHash } from 'node:crypto';

// Autoverificación del SHA-256 propio contra la implementación de Node.
for (const s of ['', 'abc', 'Control de Acceso · BUAP 2026', 'x'.repeat(1000)]) {
  const ref = createHash('sha256').update(s).digest('hex');
  if (sha256(s) !== ref) { console.error('SHA-256 incorrecto para', JSON.stringify(s)); process.exit(1); }
}

const results = runCases();
let fallos = 0;
for (const r of results) {
  if (!r.paso) fallos++;
  console.log(`${r.paso ? 'OK  ' : 'FALLA'} ${r.id.padEnd(7)} ${(r.caso || '').padEnd(4)} esperado=${r.esperado} | obtenido=${r.obtenido} | ${r.regla || ''} | ${r.motivo || ''}`);
}
console.log(`\n${results.length - fallos}/${results.length} casos correctos`);
if (process.argv.includes('--json')) {
  const { writeFileSync } = await import('node:fs');
  writeFileSync('tests/resultados.json', JSON.stringify(results, null, 2));
}
if (process.argv.includes('--md')) {
  const { writeFileSync } = await import('node:fs');
  writeFileSync('docs/PLAN_DE_PRUEBAS.md', planMarkdown(results));
  console.log('Plan de pruebas escrito en docs/PLAN_DE_PRUEBAS.md');
}
process.exit(fallos ? 1 : 0);

function planMarkdown(rs) {
  const cell = (v) => String(v ?? '').replace(/\|/g, '\\|').replace(/\n/g, ' ');
  const ok = rs.filter((r) => r.paso).length;
  const minimos = [...new Set(rs.map((r) => r.caso).filter(Boolean))].sort();
  const lines = [
    '# Plan de pruebas y resultados (Parte 10)',
    '',
    `Generado con \`node tests/run-tests.mjs --md\`. Reloj fijo: ${FIXED_NOW} (miércoles 25/11/2026, 10:00 en la Ciudad de México).`,
    'Cada caso se ejecuta en una instancia nueva y aislada de la plataforma, en memoria; no usa cuentas, redes ni sistemas reales.',
    '',
    `**Resultado: ${ok}/${rs.length} casos correctos.** Casos mínimos del proyecto cubiertos: ${minimos.join(', ')}.`,
    '',
    '## Casos mínimos del proyecto (P01–P15)',
    '',
    '| Caso | Pruebas que lo cubren | Resultado esperado | Resultado obtenido |',
    '|---|---|---|---|',
    ...minimos.map((p) => {
      const t = rs.filter((r) => r.caso === p);
      return `| ${p} | ${t.map((r) => r.id).join(', ')} | ${cell(t.map((r) => r.esperado).join(' / '))} | ${cell(t.map((r) => `${r.obtenido} (${r.regla})`).join(' / '))} |`;
    }),
    '',
  ];
  for (const [num, nombre] of Object.entries(PARTS)) {
    const t = rs.filter((r) => String(r.parte) === num);
    if (!t.length) continue;
    lines.push(`## Parte ${num} · ${nombre}`, '');
    lines.push('| ID | Caso | Objetivo | Configuración inicial | Acción ejecutada | Resultado esperado | Resultado obtenido | Evidencia | Conclusión |');
    lines.push('|---|---|---|---|---|---|---|---|---|');
    for (const r of t) {
      lines.push(`| ${r.id} | ${r.caso || ''} | ${cell(r.objetivo)} | ${cell(r.configuracion)} | ${cell(r.accion)} | ${cell(r.esperado)} | ${cell(r.obtenido)} · regla ${cell(r.regla)} · ${cell(r.motivo)} | ${cell(r.evidencia)} | ${cell(r.conclusion)} |`);
    }
    lines.push('');
  }
  return lines.join('\n');
}
