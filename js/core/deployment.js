// Parte 11 · Verificación del entorno desplegado.
// Se ejecuta desde la pestaña Pruebas en la URL pública de Azure para comprobar que la versión
// publicada usa HTTPS, recibe las cabeceras de seguridad de staticwebapp.config.json y tiene
// disponible la autenticación de Microsoft Entra ID. En local varias comprobaciones fallan: es normal.

import { fetchEntraPrincipal } from './entra.js';

const HEADERS = ['content-security-policy', 'x-frame-options', 'x-content-type-options', 'referrer-policy'];

export async function checkEnvironment({ persistent = false } = {}) {
  const items = [];
  const local = ['localhost', '127.0.0.1'].includes(location.hostname);
  const swa = /\.azurestaticapps\.net$/i.test(location.hostname);
  items.push({
    item: 'URL', valor: location.origin, ok: swa || local,
    nota: swa ? 'Azure Static Web Apps' : (local ? 'Servidor local' : 'Otro dominio (verificar)'),
  });
  items.push({
    item: 'Protocolo', valor: location.protocol, ok: location.protocol === 'https:',
    nota: location.protocol === 'https:' ? 'Tráfico cifrado con TLS' : 'Sin TLS: solo aceptable en local',
  });
  try {
    const res = await fetch(`${location.pathname.replace(/[^/]*$/, '')}index.html`, { cache: 'no-store' });
    for (const h of HEADERS) {
      const v = res.headers.get(h);
      items.push({ item: `Cabecera ${h}`, valor: v || '(ausente)', ok: Boolean(v), nota: v ? 'Aplicada por staticwebapp.config.json' : 'No la envía este servidor' });
    }
  } catch (e) {
    items.push({ item: 'Cabeceras de seguridad', valor: 'No se pudieron leer', ok: false, nota: String(e.message || e) });
  }
  const entra = await fetchEntraPrincipal();
  items.push({
    item: 'Microsoft Entra ID (/.auth/me)',
    valor: entra.disponible ? (entra.principal ? `Autenticado: ${entra.principal.userDetails} (${entra.principal.identityProvider})` : 'Disponible, sin sesión') : 'No disponible',
    ok: entra.disponible,
    nota: entra.disponible ? 'Autenticación integrada de Static Web Apps' : 'En local se usa la autenticación simulada',
  });
  items.push({
    item: 'Almacenamiento del navegador', valor: persistent ? 'localStorage' : 'Memoria', ok: persistent,
    nota: 'Los datos de la simulación viven en este navegador',
  });
  return { fecha: new Date().toISOString(), items };
}
