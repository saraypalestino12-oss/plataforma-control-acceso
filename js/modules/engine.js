// Parte 4 · Motor de autorización (sección #10 del reporte)
//
// Cada solicitud contiene: identidad solicitante, recurso, operación, fecha y hora, y contexto.
// La fecha y hora la pone el propio motor con su reloj (no el cliente), y el contexto que envía
// la interfaz solo puede volver más estricta la decisión (marcar el equipo como no confiable).
//
// Orden de evaluación (la primera comprobación que falla produce DENEGADO con su regla):
//   1. Solicitud válida ............ VAL-SOL
//   2. Sesión autenticada .......... AUTH-01
//   3. Cuenta activa ............... ABAC-CUENTA  (ABAC-03)
//   4. Permiso del rol ............. RBAC-REC     (matriz de acceso)
//   5. Recurso existente ........... REC-01       (se comprueba DESPUÉS del rol: quien no tiene el
//                                                  permiso no averigua qué recursos existen)
//   6. Operación aplicable ......... VAL-OP
//   7. Relación (ReBAC) ............ REBAC-GRUPO (R2) · REBAC-TEC (R3)
//   8. Condiciones (ABAC) .......... ABAC-ESTADO · ABAC-DEPTO (01) · ABAC-HORARIO (02)
//                                    ABAC-UBICACION (05) · ABAC-CONFIANZA (04) · ABAC-NIVEL (06)
//   9. Sin fallos .................. PERMITIDO
// Si ninguna regla permite la solicitud, se deniega (denegar por defecto).
// Conocer el identificador de un recurso no concede nada: se evalúan siempre los pasos 4 a 8.

import { clone, withinSchedule, describeSchedule } from '../core/util.js';
import { checkPermission, allow, deny, identityOf } from '../core/authz.js';
import { RESOURCE_TYPES, RESOURCE_OPERATIONS } from '../data/seed.js';

/** Permiso RBAC que exige cada operación sobre un recurso. */
export const OPERATION_PERMISSION = {
  consultar: 'recursos:consultar',
  usar: 'recursos:usar',
  modificar: 'recursos:modificar',
  autorizar: 'solicitudes:autorizar',
};

/** Roles de supervisión que pueden CONSULTAR recursos de cualquier clasificación. */
export const OVERSIGHT_ROLES = ['Administrador', 'Auditor'];

/**
 * Catálogo de políticas que aplica el motor. "ref" es el identificador usado en el reporte.
 * Las políticas fijas no pueden deshabilitarse, ni siquiera por el Administrador.
 */
export const POLICIES = [
  { id: 'DENY-DEFAULT', ref: 'Base', modelo: 'Base', nombre: 'Denegar por defecto', fija: true,
    descripcion: 'Toda solicitud que no cumpla todas las reglas se deniega.' },
  { id: 'AUTH-01', ref: 'Base', modelo: 'Autenticación', nombre: 'Sesión autenticada', fija: true,
    descripcion: 'Sin una identidad autenticada no se evalúa nada más.' },
  { id: 'ABAC-CUENTA', ref: 'ABAC-03', modelo: 'ABAC', nombre: 'Cuenta activa', fija: true,
    descripcion: 'Una cuenta deshabilitada o dada de baja no puede acceder a ningún recurso.' },
  { id: 'RBAC-REC', ref: 'RBAC', modelo: 'RBAC', nombre: 'Permiso del rol', fija: true,
    descripcion: 'El rol debe tener el permiso que exige la operación (matriz de acceso).' },
  { id: 'REBAC-GRUPO', ref: 'R2', modelo: 'ReBAC', nombre: 'Profesor responsable del grupo', fija: false,
    descripcion: 'Un profesor solo opera recursos de los grupos que imparte, no los de otros profesores.' },
  { id: 'REBAC-TEC', ref: 'R3', modelo: 'ReBAC', nombre: 'Técnico asignado', fija: false,
    descripcion: 'Un técnico solo modifica los equipos y servidores que tiene asignados.' },
  { id: 'ABAC-ESTADO', ref: 'ABAC-04', modelo: 'ABAC', nombre: 'Estado del recurso', fija: false,
    descripcion: 'Un recurso en mantenimiento no puede usarse ni recibir autorizaciones.' },
  { id: 'ABAC-DEPTO', ref: 'ABAC-01', modelo: 'ABAC', nombre: 'Departamento del usuario', fija: false,
    descripcion: 'Un estudiante solo consulta y usa recursos de su propio departamento.' },
  { id: 'ABAC-HORARIO', ref: 'ABAC-02', modelo: 'ABAC', nombre: 'Horario de acceso', fija: false,
    descripcion: 'El técnico modifica solo en su horario; el estudiante usa los equipos solo en el horario del laboratorio.' },
  { id: 'ABAC-UBICACION', ref: 'ABAC-05', modelo: 'ABAC', nombre: 'Ubicación lógica (VLAN)', fija: false,
    descripcion: 'La solicitud debe originarse en una VLAN permitida para el recurso.' },
  { id: 'ABAC-CONFIANZA', ref: 'ABAC-04', modelo: 'ABAC', nombre: 'Equipo de origen confiable', fija: false,
    descripcion: 'Desde un equipo no confiable no se opera sobre recursos de clasificación 2 o 3.' },
  { id: 'ABAC-NIVEL', ref: 'ABAC-06', modelo: 'ABAC', nombre: 'Nivel de clasificación', fija: false,
    descripcion: 'El nivel del usuario debe ser mayor o igual a la clasificación del recurso (salvo la consulta de Administrador y Auditor).' },
];

export class AuthorizationEngine {
  /**
   * @param {object} deps
   * @param {object} deps.storage   persistencia (estado habilitado/deshabilitado de las políticas)
   * @param {object} deps.audit     bitácora
   * @param {Function} deps.clock   reloj del "servidor": la fecha y hora de la solicitud sale de aquí
   * @param {object} deps.network   módulo de red, para resolver la VLAN del equipo de origen
   * @param {Function} deps.resource búsqueda de un recurso por id (módulo de recursos)
   */
  constructor({ storage, audit, clock = () => new Date(), network = null, resource = () => null }) {
    this.storage = storage;
    this.audit = audit;
    this.clock = clock;
    this.network = network;
    this.resource = resource;
    const saved = storage.get('politicas', {}) || {};
    this.policies = POLICIES.map((p) => ({ ...p, habilitada: p.fija ? true : saved[p.id] !== false }));
  }

  save() {
    this.storage.set('politicas', Object.fromEntries(this.policies.map((p) => [p.id, p.habilitada])));
  }

  enabled(id) { return this.policies.find((p) => p.id === id)?.habilitada !== false; }

  /**
   * Evaluación PURA de una solicitud (no registra nada). La usan request() y el listado de recursos.
   * @param {object|null} user identidad autenticada (la de la sesión; nunca la elige el cliente)
   * @param {{recurso:string, operacion:string, contexto?:{equipoOrigen?:string, dispositivoConfiable?:boolean}}} sol
   */
  evaluate(user, sol = {}) {
    const fechaHora = this.clock();
    const contexto = { ...(sol.contexto || {}) };
    const solicitud = {
      identidad: identityOf(user),
      recurso: String(sol.recurso ?? ''),
      operacion: String(sol.operacion ?? ''),
      fechaHora: fechaHora.toISOString(),
      contexto,
    };
    const traza = [];
    const step = (regla, paso, estado, detalle) => traza.push({ regla, paso, estado, detalle });
    const fail = (regla, paso, motivo) => {
      step(regla, paso, 'falla', motivo);
      return { ...deny(regla, motivo), traza, solicitud };
    };

    // 1. Validación de la solicitud
    if (!/^[A-Z0-9-]{1,40}$/i.test(solicitud.recurso) || !RESOURCE_OPERATIONS[solicitud.operacion]) {
      return fail('VAL-SOL', 'Solicitud válida', 'Solicitud mal formada: recurso u operación no válidos');
    }
    step('VAL-SOL', 'Solicitud válida', 'cumple', `${solicitud.operacion} sobre ${solicitud.recurso}`);

    // 2–3. Identidad y estado de la cuenta
    if (!user) return fail('AUTH-01', 'Sesión autenticada', 'No hay una sesión autenticada');
    step('AUTH-01', 'Sesión autenticada', 'cumple', `${user.id} · ${user.rol}`);
    if (user.estado !== 'activo') return fail('ABAC-CUENTA', 'Cuenta activa', `La cuenta ${user.id} está en estado "${user.estado}"`);
    step('ABAC-CUENTA', 'Cuenta activa', 'cumple', 'Cuenta en estado "activo"');

    // 4. RBAC
    const permiso = OPERATION_PERMISSION[solicitud.operacion];
    const rbac = checkPermission(user, permiso);
    if (rbac.decision !== 'PERMITIDO') return fail('RBAC-REC', 'Permiso del rol', rbac.motivo);
    step('RBAC-REC', 'Permiso del rol', 'cumple', rbac.motivo);

    // 5–6. Recurso y operación
    const r = this.resource(solicitud.recurso);
    if (!r) return fail('REC-01', 'Recurso existente', `El recurso "${solicitud.recurso}" no existe`);
    step('REC-01', 'Recurso existente', 'cumple', `${r.id} · ${RESOURCE_TYPES[r.tipo].nombre}`);
    if (!RESOURCE_TYPES[r.tipo].operaciones.includes(solicitud.operacion)) {
      return fail('VAL-OP', 'Operación aplicable', `"${solicitud.operacion}" no se aplica a un ${RESOURCE_TYPES[r.tipo].nombre.toLowerCase()}`);
    }
    step('VAL-OP', 'Operación aplicable', 'cumple', `${RESOURCE_TYPES[r.tipo].nombre} admite "${solicitud.operacion}"`);

    // 7. ReBAC
    let reglaDecisiva = 'RBAC-REC';
    const omitida = (id, paso) => step(id, paso, 'omitida', 'Política deshabilitada por el Administrador');
    if (user.rol === 'Profesor') {
      if (!this.enabled('REBAC-GRUPO')) omitida('REBAC-GRUPO', 'Relación profesor–grupo (R2)');
      else if (!r.grupo || !(user.grupos || []).includes(r.grupo)) {
        return fail('REBAC-GRUPO', 'Relación profesor–grupo (R2)', r.grupo
          ? `${r.id} pertenece al grupo ${r.grupo}, que no imparte ${user.id}`
          : `${r.id} no pertenece a ningún grupo académico de ${user.id}`);
      } else {
        step('REBAC-GRUPO', 'Relación profesor–grupo (R2)', 'cumple', `${user.id} imparte ${r.grupo}`);
        reglaDecisiva = 'REBAC-GRUPO';
      }
    } else step('REBAC-GRUPO', 'Relación profesor–grupo (R2)', 'no aplica', `Solo aplica al rol Profesor`);

    if (user.rol === 'Técnico' && solicitud.operacion === 'modificar') {
      if (!this.enabled('REBAC-TEC')) omitida('REBAC-TEC', 'Relación técnico–equipo (R3)');
      else if (r.tecnico !== user.id) {
        return fail('REBAC-TEC', 'Relación técnico–equipo (R3)', `${r.id} no está asignado al técnico ${user.id}`);
      } else {
        step('REBAC-TEC', 'Relación técnico–equipo (R3)', 'cumple', `${r.id} está asignado a ${user.id}`);
        reglaDecisiva = 'REBAC-TEC';
      }
    } else step('REBAC-TEC', 'Relación técnico–equipo (R3)', 'no aplica', 'Solo aplica cuando un técnico modifica');

    // 8. ABAC
    const abac = (id, paso, aplica, cumple, okMsg, badMsg) => {
      if (!aplica) { step(id, paso, 'no aplica', okMsg); return null; }
      if (!this.enabled(id)) { omitida(id, paso); return null; }
      if (!cumple) return fail(id, paso, badMsg);
      step(id, paso, 'cumple', okMsg);
      return null;
    };
    const checks = [];
    const op = solicitud.operacion;

    checks.push(() => abac('ABAC-ESTADO', 'Estado del recurso',
      ['usar', 'autorizar'].includes(op), r.estado !== 'mantenimiento',
      `${r.id} está "${r.estado}"`, `${r.id} está en mantenimiento: no puede usarse ni recibir autorizaciones`));

    checks.push(() => abac('ABAC-DEPTO', 'Departamento (ABAC-01)',
      user.rol === 'Estudiante', r.departamento === user.departamento,
      user.rol === 'Estudiante' ? `Mismo departamento: ${r.departamento}` : 'Solo aplica al rol Estudiante',
      `${r.id} es del departamento "${r.departamento}" y ${user.id} es de "${user.departamento}"`));

    const horario = user.rol === 'Técnico' && op === 'modificar' ? user.horario
      : (user.rol === 'Estudiante' && op === 'usar' ? r.horarioUso : null);
    checks.push(() => abac('ABAC-HORARIO', 'Horario (ABAC-02)',
      Boolean(horario), horario ? withinSchedule(fechaHora, horario) : true,
      horario ? `Dentro del horario ${describeSchedule(horario)}` : 'Sin restricción de horario para esta operación',
      `Fuera del horario permitido (${describeSchedule(horario)})`));

    const origenId = contexto.equipoOrigen || user.equipo || null;
    const origen = origenId && this.network ? this.network.host(origenId) : null;
    contexto.equipoOrigen = origenId;
    contexto.vlanOrigen = origen?.vlan ?? null;
    const vlans = r.vlansPermitidas || [];
    checks.push(() => abac('ABAC-UBICACION', 'Ubicación lógica (ABAC-05)',
      vlans.length > 0, Boolean(origen) && vlans.includes(origen.vlan),
      origen ? `Origen ${origen.id} en VLAN ${origen.vlan}; permitidas: ${vlans.join(', ')}` : 'Sin restricción de ubicación',
      origen ? `La solicitud viene de ${origen.id} (VLAN ${origen.vlan}) y ${r.id} solo admite las VLAN ${vlans.join(', ')}`
        : `No se conoce el equipo de origen (${origenId || 'ninguno'}): ubicación no verificable`));

    const confiable = (origen ? origen.confiable !== false : true) && contexto.dispositivoConfiable !== false;
    contexto.dispositivoConfiable = confiable;
    checks.push(() => abac('ABAC-CONFIANZA', 'Equipo confiable (ABAC-04)',
      r.clasificacion >= 2, confiable,
      r.clasificacion >= 2 ? 'El equipo de origen es confiable' : 'El recurso es de clasificación 1',
      `El equipo de origen no es confiable y ${r.id} tiene clasificación ${r.clasificacion}`));

    const lecturaSupervision = op === 'consultar' && OVERSIGHT_ROLES.includes(user.rol);
    checks.push(() => abac('ABAC-NIVEL', 'Nivel de clasificación (ABAC-06)',
      !lecturaSupervision, (user.nivelAcceso ?? 0) >= r.clasificacion,
      lecturaSupervision ? 'Consulta de supervisión (Administrador o Auditor)' : `Nivel ${user.nivelAcceso} ≥ clasificación ${r.clasificacion}`,
      `Nivel de acceso insuficiente (${user.nivelAcceso} < clasificación ${r.clasificacion})`));

    for (const c of checks) {
      const res = c();
      if (res) return res;
    }

    // 9. Todas las comprobaciones se cumplen
    const cumplidas = traza.filter((t) => t.estado === 'cumple').length;
    const motivo = `${user.rol} puede "${op}" sobre ${r.id}: se cumplen ${cumplidas} comprobaciones`
      + `${traza.some((t) => t.estado === 'omitida') ? ' (con políticas deshabilitadas)' : ''}`;
    return { ...allow(reglaDecisiva, motivo), traza, solicitud };
  }

  /** Evalúa y registra la decisión en la auditoría. */
  decide(user, sol, { administrativa = false } = {}) {
    const r = this.evaluate(user, sol);
    const evento = this.audit.recordDecision({
      user,
      recurso: `recurso/${r.solicitud.recurso || '?'}`,
      operacion: r.solicitud.operacion || '?',
      result: r,
      administrativa,
      detalles: {
        fechaHora: r.solicitud.fechaHora,
        contexto: r.solicitud.contexto,
        traza: r.traza.map((t) => `${t.regla}:${t.estado}`),
      },
    });
    return { ...r, evento: evento.id };
  }

  /** Consulta del catálogo de políticas (requiere politicas:consultar). */
  listPolicies(actor) {
    const perm = checkPermission(actor, 'politicas:consultar');
    return perm.decision === 'PERMITIDO' ? { ...perm, politicas: clone(this.policies) } : { ...perm, politicas: [] };
  }

  /** Habilita o deshabilita una política (requiere politicas:modificar). Las fijas no se pueden tocar. */
  setPolicyEnabled(actor, policyId, habilitada) {
    const recurso = `politica/${policyId}`;
    const operacion = habilitada ? 'habilitar_politica' : 'deshabilitar_politica';
    let r = checkPermission(actor, 'politicas:modificar');
    const pol = this.policies.find((p) => p.id === policyId);
    if (r.decision === 'PERMITIDO' && !pol) r = deny('VAL-POL', `La política ${policyId} no existe`);
    if (r.decision === 'PERMITIDO' && pol.fija) r = deny('POL-FIJA', `La política ${policyId} es fija y no puede modificarse`);
    if (r.decision !== 'PERMITIDO') {
      const ev = this.audit.recordDecision({ user: actor, recurso, operacion, result: r, administrativa: true });
      return { ...r, evento: ev.id };
    }
    const anterior = pol.habilitada;
    pol.habilitada = Boolean(habilitada);
    this.save();
    const ok = allow('RBAC-01', `Política ${policyId} (${pol.ref}) ${pol.habilitada ? 'habilitada' : 'deshabilitada'}`);
    const ev = this.audit.record({
      tipo: 'MOD_POLITICAS', user: actor, recurso, operacion, resultado: 'PERMITIDO',
      motivo: ok.motivo, regla: ok.regla, detalles: { anterior, nuevo: pol.habilitada },
    });
    return { ...ok, evento: ev.id };
  }
}
