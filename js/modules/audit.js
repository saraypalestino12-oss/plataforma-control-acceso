// Parte 9 · Módulo de auditoría
// - Bitácora de solo anexado (append-only): no existe ninguna operación que modifique o borre eventos.
// - Cada evento se encadena con el hash SHA-256 del anterior: cualquier alteración
//   posterior (por ejemplo, editando localStorage a mano) se detecta con verifyIntegrity().
// - Consultar y exportar requieren permiso; los intentos de modificar o eliminar se
//   deniegan a TODOS los roles (incluido Administrador) y quedan registrados.

import { sha256, deepFreeze, clone } from '../core/util.js';
import { checkPermission, identityOf, deny } from '../core/authz.js';

export const EVENT_TYPES = {
  LOGIN: 'Inicio de sesión',
  LOGOUT: 'Cierre de sesión',
  ACCESO_PERMITIDO: 'Solicitud de acceso permitida',
  ACCESO_DENEGADO: 'Solicitud de acceso denegada',
  MOD_ROLES: 'Modificación de roles',
  MOD_USUARIO: 'Modificación de usuarios',
  MOD_POLITICAS: 'Modificación de políticas',
  MOD_DISPOSITIVO: 'Modificación de dispositivos',
  MOD_RECURSO: 'Modificación de recursos',
  INTENTO_ADMIN_NO_AUTORIZADO: 'Intento de operación administrativa no autorizada',
};

// Severidad: los cambios de políticas o roles y los intentos administrativos no autorizados
// se marcan como alerta crítica (control de la amenaza AM-04 del análisis de amenazas).
export const SEVERITY = {
  LOGIN: 'info', LOGOUT: 'info', ACCESO_PERMITIDO: 'info',
  ACCESO_DENEGADO: 'advertencia', MOD_DISPOSITIVO: 'advertencia', MOD_RECURSO: 'advertencia',
  MOD_USUARIO: 'advertencia', MOD_ROLES: 'crítica', MOD_POLITICAS: 'crítica', INTENTO_ADMIN_NO_AUTORIZADO: 'crítica',
};

const GENESIS = '0'.repeat(64);
const STORAGE_KEY = 'auditoria';

// Campos que entran en el hash (orden fijo para que el cálculo sea reproducible).
const hashable = (e) => JSON.stringify([
  e.id, e.secuencia, e.fecha, e.tipo, e.severidad, e.identidad, e.recurso, e.operacion,
  e.resultado, e.motivo, e.regla, e.detalles, e.hashAnterior,
]);

export class AuditLog {
  constructor({ storage, clock = () => new Date() }) {
    this.storage = storage;
    this.clock = clock;
    this.events = (storage.get(STORAGE_KEY, []) || []).map(deepFreeze);
  }

  /** Uso interno de los módulos: registra un evento. No es una operación expuesta al usuario. */
  record({ tipo, user = null, identidad, recurso, operacion, resultado, motivo, regla = '—', detalles = null }) {
    if (!EVENT_TYPES[tipo]) throw new Error(`Tipo de evento desconocido: ${tipo}`);
    const secuencia = this.events.length + 1;
    const prev = this.events[this.events.length - 1];
    const evento = {
      id: `EVT-${String(secuencia).padStart(6, '0')}`,
      secuencia,
      fecha: this.clock().toISOString(),
      tipo,
      severidad: SEVERITY[tipo],
      identidad: identidad || identityOf(user),
      recurso: String(recurso),
      operacion: String(operacion),
      resultado,
      motivo: String(motivo),
      regla,
      detalles: detalles ? clone(detalles) : null,
      hashAnterior: prev ? prev.hash : GENESIS,
    };
    evento.hash = sha256(hashable(evento));
    deepFreeze(evento);
    this.events.push(evento);
    this.storage.set(STORAGE_KEY, this.events);
    return evento;
  }

  /** Registra una decisión de autorización como permitida o denegada. */
  recordDecision({ user, recurso, operacion, result, administrativa = false, detalles = null }) {
    let tipo = result.decision === 'PERMITIDO' ? 'ACCESO_PERMITIDO' : 'ACCESO_DENEGADO';
    if (result.decision === 'DENEGADO' && administrativa && user) tipo = 'INTENTO_ADMIN_NO_AUTORIZADO';
    return this.record({
      tipo, user, recurso, operacion, resultado: result.decision, motivo: result.motivo, regla: result.regla, detalles,
    });
  }

  /** Filtros: usuario (id), desde/hasta (ISO o Date), recurso (texto), resultado, tipo. */
  static applyFilters(events, f = {}) {
    const desde = f.desde ? new Date(f.desde).getTime() : null;
    const hasta = f.hasta ? new Date(f.hasta).getTime() : null;
    const recurso = (f.recurso || '').trim().toLowerCase();
    return events.filter((e) => {
      const t = new Date(e.fecha).getTime();
      if (f.usuario && e.identidad.id !== f.usuario) return false;
      if (desde !== null && t < desde) return false;
      if (hasta !== null && t > hasta) return false;
      if (recurso && !e.recurso.toLowerCase().includes(recurso)) return false;
      if (f.resultado && e.resultado !== f.resultado) return false;
      if (f.tipo && e.tipo !== f.tipo) return false;
      if (f.severidad && e.severidad !== f.severidad) return false;
      return true;
    });
  }

  /** Consulta protegida (RF08). La propia consulta queda registrada. */
  query(user, filtros = {}) {
    const result = checkPermission(user, 'auditoria:consultar');
    if (result.decision !== 'PERMITIDO') {
      this.recordDecision({ user, recurso: 'auditoria', operacion: 'consultar', result, administrativa: true });
      return { ...result, eventos: [] };
    }
    const eventos = AuditLog.applyFilters(this.events, filtros);
    this.recordDecision({
      user, recurso: 'auditoria', operacion: 'consultar', result,
      detalles: { filtros, coincidencias: eventos.length },
    });
    return { ...result, eventos };
  }

  /** Exportación protegida (RF12) en CSV o JSON. */
  export(user, formato = 'csv', filtros = {}) {
    const result = checkPermission(user, 'auditoria:exportar');
    this.recordDecision({ user, recurso: 'auditoria', operacion: `exportar_${formato}`, result, administrativa: true });
    if (result.decision !== 'PERMITIDO') return { ...result, contenido: null };
    const eventos = AuditLog.applyFilters(this.events, filtros);
    const contenido = formato === 'json' ? JSON.stringify(eventos, null, 2) : AuditLog.toCsv(eventos);
    return { ...result, contenido, total: eventos.length };
  }

  static toCsv(eventos) {
    const cols = ['id', 'fecha', 'tipo', 'severidad', 'usuario', 'rol', 'recurso', 'operacion', 'resultado', 'motivo', 'regla', 'hash'];
    const esc = (v) => {
      let s = String(v ?? '');
      if (/^[=+\-@]/.test(s)) s = `'${s}`; // evita inyección de fórmulas al abrir en Excel
      return `"${s.replace(/"/g, '""')}"`;
    };
    const rows = eventos.map((e) => [
      e.id, e.fecha, EVENT_TYPES[e.tipo], e.severidad, e.identidad.id, e.identidad.rol, e.recurso, e.operacion,
      e.resultado, e.motivo, e.regla, e.hash,
    ].map(esc).join(','));
    return [cols.join(','), ...rows].join('\n');
  }

  /** Intento de modificar un evento: siempre denegado, para cualquier rol. */
  update(user, eventId, _cambios) {
    const result = user
      ? deny('AUD-INMUTABLE', 'La bitácora es de solo anexado: ningún rol puede modificar eventos')
      : deny('AUTH-01', 'No hay una sesión autenticada');
    this.recordDecision({ user, recurso: `auditoria/${eventId}`, operacion: 'modificar', result, administrativa: true });
    return result;
  }

  /** Intento de eliminar un evento: siempre denegado, para cualquier rol. */
  delete(user, eventId) {
    const result = user
      ? deny('AUD-INMUTABLE', 'La bitácora es de solo anexado: ningún rol puede eliminar eventos')
      : deny('AUTH-01', 'No hay una sesión autenticada');
    this.recordDecision({ user, recurso: `auditoria/${eventId}`, operacion: 'eliminar', result, administrativa: true });
    return result;
  }

  /**
   * Recalcula la cadena de hashes. Detecta eventos alterados, eliminados o reordenados.
   * @param {Array} [eventos] permite verificar una copia externa (p. ej. lo que hay en localStorage).
   */
  verifyIntegrity(eventos = this.storage.get(STORAGE_KEY, this.events)) {
    let prevHash = GENESIS;
    for (let i = 0; i < eventos.length; i++) {
      const e = eventos[i];
      if (e.secuencia !== i + 1) return { ok: false, indice: i, id: e.id, motivo: 'Secuencia rota: falta o sobra un evento' };
      if (e.hashAnterior !== prevHash) return { ok: false, indice: i, id: e.id, motivo: 'El hash anterior no coincide: se eliminó o reordenó un evento' };
      if (sha256(hashable(e)) !== e.hash) return { ok: false, indice: i, id: e.id, motivo: 'El contenido del evento fue alterado' };
      prevHash = e.hash;
    }
    return { ok: true, total: eventos.length, ultimoHash: prevHash };
  }

  get all() { return this.events; }
}
