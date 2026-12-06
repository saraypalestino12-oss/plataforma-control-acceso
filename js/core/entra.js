// Sección #11 · Integración con Microsoft Entra ID a través de Azure Static Web Apps.
// Static Web Apps expone la identidad autenticada en /.auth/me (sin tokens). Esta función solo
// la LEE: la autenticación la hace Entra ID y la autorización la decide la aplicación.
// En local (python -m http.server) /.auth/me no existe y se usa la autenticación simulada.

export const AUTH_ROUTES = {
  login: '/.auth/login/aad?post_login_redirect_uri=/',
  logout: '/.auth/logout?post_logout_redirect_uri=/',
  me: '/.auth/me',
};

/** ¿Se exige Entra ID antes de abrir una sesión cuando /.auth está disponible? */
export const REQUIRE_ENTRA_WHEN_AVAILABLE = true;

/**
 * @returns {Promise<{disponible:boolean, principal:object|null}>}
 */
export async function fetchEntraPrincipal(fetchImpl = globalThis.fetch) {
  if (typeof fetchImpl !== 'function' || typeof location === 'undefined' || location.protocol === 'file:') {
    return { disponible: false, principal: null };
  }
  try {
    const res = await fetchImpl(AUTH_ROUTES.me, { cache: 'no-store', credentials: 'same-origin' });
    const contentType = res.headers.get('content-type') || '';
    const json = res.ok && contentType.includes('json') ? await res.json() : null;
    return interpretAuthMe({ ok: res.ok, contentType, json });
  } catch {
    return { disponible: false, principal: null };
  }
}

/** Interpreta la respuesta de /.auth/me (función pura, se prueba en AUT-05). */
export function interpretAuthMe({ ok, contentType = '', json = null }) {
  if (!ok || !contentType.includes('json') || !json || typeof json !== 'object' || !('clientPrincipal' in json)) {
    return { disponible: false, principal: null };
  }
  const p = json.clientPrincipal;
  return {
    disponible: true,
    principal: p ? {
      identityProvider: String(p.identityProvider || ''),
      userId: String(p.userId || ''),
      userDetails: String(p.userDetails || ''),
      userRoles: Array.isArray(p.userRoles) ? p.userRoles.map(String) : [],
    } : null,
  };
}
