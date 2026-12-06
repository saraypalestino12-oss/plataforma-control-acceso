// Sesión de la aplicación (sección #11).
// - AUTENTICACIÓN: en Azure Static Web Apps la hace Microsoft Entra ID (/.auth/login/aad); la página
//   lee la identidad autenticada en /.auth/me (js/core/entra.js) y la guarda con setEntra().
//   Cuando Entra ID está disponible, no se puede abrir una sesión de la aplicación sin haber
//   iniciado sesión en Entra ID (regla AUTH-ENTRA).
// - AUTORIZACIÓN: la decide la aplicación con la identidad de prueba seleccionada (rol, grupos,
//   atributos). En local (sin /.auth) la autenticación se simula y no se piden contraseñas.
// Las identidades las administra el módulo de identidades (js/modules/identity.js, sección #9).

import { deny, allow } from './authz.js';

export class Session {
  constructor({ storage, audit, directory }) {
    this.storage = storage;
    this.audit = audit;
    this.directory = directory;
    this.currentId = storage.get('sesion', null);
    this.entra = { disponible: false, requerida: false, principal: null };
  }

  /** Registra el resultado de /.auth/me. requerida=true obliga a autenticarse en Entra ID primero. */
  setEntra({ disponible = false, requerida = false, principal = null } = {}) {
    this.entra = { disponible, requerida: disponible && requerida, principal: principal || null };
    // Si la sesión de Entra ID terminó, la de la aplicación también.
    if (this.entra.requerida && !this.entra.principal && this.currentId) {
      this.currentId = null;
      this.storage.set('sesion', null);
    }
  }

  /** Datos mínimos del principal de Entra ID para la auditoría (nunca tokens ni claims completos). */
  entraSummary() {
    const p = this.entra.principal;
    return p ? { proveedor: p.identityProvider, usuario: p.userDetails, id: p.userId } : null;
  }

  get user() {
    const u = this.currentId ? this.directory.get(this.currentId) : null;
    return u && u.estado === 'activo' ? u : null;
  }

  login(userId) {
    const u = this.directory.get(userId);
    if (!u) {
      this.audit.record({ tipo: 'LOGIN', identidad: { id: String(userId), nombre: 'Desconocido', rol: '—' }, recurso: 'sesion', operacion: 'iniciar_sesion', resultado: 'DENEGADO', motivo: 'Identidad inexistente', regla: 'AUTH-02' });
      return deny('AUTH-02', 'Identidad inexistente');
    }
    if (u.estado !== 'activo') {
      this.audit.record({ tipo: 'LOGIN', user: u, recurso: 'sesion', operacion: 'iniciar_sesion', resultado: 'DENEGADO', motivo: `Cuenta en estado "${u.estado}"`, regla: 'ABAC-CUENTA' });
      return deny('ABAC-CUENTA', `La cuenta ${u.id} está en estado "${u.estado}"`);
    }
    if (this.entra.requerida && !this.entra.principal) {
      this.audit.record({ tipo: 'LOGIN', user: u, recurso: 'sesion', operacion: 'iniciar_sesion', resultado: 'DENEGADO', motivo: 'No hay una sesión de Microsoft Entra ID', regla: 'AUTH-ENTRA' });
      return deny('AUTH-ENTRA', 'Primero inicia sesión con Microsoft Entra ID');
    }
    if (this.user) this.logout();
    this.currentId = u.id;
    this.storage.set('sesion', u.id);
    const entra = this.entraSummary();
    const regla = entra ? 'AUTH-ENTRA' : 'AUTH-SIM';
    const motivo = entra ? `Autenticado en Entra ID como ${entra.usuario}; identidad de la aplicación ${u.id}` : 'Identidad de prueba seleccionada (autenticación simulada)';
    this.audit.record({ tipo: 'LOGIN', user: u, recurso: 'sesion', operacion: 'iniciar_sesion', resultado: 'PERMITIDO', motivo, regla, detalles: entra ? { entra } : null });
    return allow(regla, `Sesión iniciada como ${u.nombre} (${u.rol})`);
  }

  logout() {
    const u = this.user;
    if (!u) return deny('AUTH-01', 'No hay una sesión activa');
    this.audit.record({ tipo: 'LOGOUT', user: u, recurso: 'sesion', operacion: 'cerrar_sesion', resultado: 'PERMITIDO', motivo: 'Cierre de sesión solicitado por el usuario', regla: 'AUTH-SIM' });
    this.currentId = null;
    this.storage.set('sesion', null);
    return allow('AUTH-SIM', 'Sesión cerrada');
  }
}
