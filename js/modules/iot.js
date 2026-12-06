// Parte 7 · Simulación de dispositivos IoT
// Dos tipos de solicitud:
//  1) Un USUARIO pide operar un dispositivo (abrir cerradura, activar sensor, ...).
//  2) Un DISPOSITIVO inicia una operación hacia otro equipo (publicar telemetría, ...).
// Orden de evaluación (la primera condición que falla decide DENEGADO):
//  sesión → existencia del recurso → cuenta activa → estado del dispositivo → RBAC del
//  dispositivo → ReBAC técnico-dispositivo → ABAC horario → ABAC nivel de acceso → PERMITIDO.

import { clone, withinSchedule, describeSchedule } from '../core/util.js';
import { checkPermission, allow, deny } from '../core/authz.js';
import { DEVICES, DEVICE_OPERATIONS, MAINTENANCE_OPS, READ_OPS, ROLES } from '../data/seed.js';

export class IoTModule {
  constructor({ storage, audit, clock = () => new Date() }) {
    this.storage = storage;
    this.audit = audit;
    this.clock = clock;
    this.network = null; // se inyecta después (dependencia circular IoT ↔ red)
    this.devices = storage.get('dispositivos', null) || clone(DEVICES);
  }

  save() { this.storage.set('dispositivos', this.devices); }
  list() { return this.devices; }
  get(id) { return this.devices.find((d) => d.id === id) || null; }

  /** Evaluación pura de una solicitud de usuario sobre un dispositivo. */
  evaluateUserRequest(user, deviceId, operacion, now = this.clock()) {
    if (!user) return deny('AUTH-01', 'No hay una sesión autenticada');
    const d = this.get(deviceId);
    if (!d) return deny('REC-01', `El recurso "${deviceId}" no existe`);
    if (!DEVICE_OPERATIONS[operacion]) return deny('VAL-OP', `Operación no válida: ${operacion}`);
    if (user.estado !== 'activo') return deny('ABAC-CUENTA', `La cuenta ${user.id} está en estado "${user.estado}"`);
    if (d.estado === 'deshabilitado' && operacion !== 'consultar') {
      return deny('ABAC-ESTADO', `${d.id} está deshabilitado: solo un administrador puede rehabilitarlo`);
    }
    if (d.estado === 'inactivo' && !['consultar', 'activar'].includes(operacion)) {
      return deny('ABAC-ESTADO', `${d.id} está inactivo: primero debe activarse`);
    }
    const roles = d.permisos[operacion] || [];
    if (!roles.includes(user.rol)) {
      return deny('RBAC-DISP', `El rol ${user.rol} no tiene el permiso "${operacion}" sobre ${d.id}`);
    }
    if (user.rol === 'Técnico' && !READ_OPS.includes(operacion)) {
      if (!(user.dispositivosAsignados || []).includes(d.id)) {
        return deny('REBAC-TEC', `${d.id} no está asignado al técnico ${user.id}`);
      }
      if (MAINTENANCE_OPS.includes(operacion) && !withinSchedule(now, user.horario)) {
        return deny('ABAC-HORARIO', `Fuera del horario autorizado del técnico (${describeSchedule(user.horario)})`);
      }
    }
    if (user.rol === 'Estudiante' && d.horarioUso && !withinSchedule(now, d.horarioUso)) {
      return deny('ABAC-HORARIO', `Fuera del horario de uso de ${d.id} (${describeSchedule(d.horarioUso)})`);
    }
    if (!READ_OPS.includes(operacion) && user.rol !== 'Administrador' && (user.nivelAcceso ?? 0) < d.nivelAcceso) {
      return deny('ABAC-NIVEL', `Nivel de acceso insuficiente (${user.nivelAcceso} < ${d.nivelAcceso})`);
    }
    return allow('RBAC-DISP', `El rol ${user.rol} puede "${operacion}" sobre ${d.id} y se cumplen las condiciones`);
  }

  applyEffect(d, operacion) {
    switch (operacion) {
      case 'abrir': d.lectura.cerradura = 'abierta'; break;
      case 'cerrar': d.lectura.cerradura = 'cerrada'; break;
      case 'activar': d.estado = 'activo'; break;
      case 'desactivar': d.estado = 'inactivo'; break;
      case 'reiniciar': d.lectura.ultimoReinicio = this.clock().toISOString(); break;
      default: break;
    }
    this.save();
  }

  /** Solicitud de un usuario: evalúa, aplica el efecto si procede y registra la decisión. */
  requestUserOperation(user, deviceId, operacion) {
    const r = this.evaluateUserRequest(user, deviceId, operacion);
    if (r.decision === 'PERMITIDO') this.applyEffect(this.get(deviceId), operacion);
    const administrativa = MAINTENANCE_OPS.includes(operacion);
    const evento = this.audit.recordDecision({ user, recurso: `dispositivo/${deviceId}`, operacion, result: r, administrativa });
    return { ...r, evento: evento.id, dispositivo: this.get(deviceId) ? clone(this.get(deviceId)) : null };
  }

  /** Operación iniciada por el propio dispositivo: se recopilan TODOS los motivos de denegación. */
  requestDeviceOperation(deviceId, operacion, destino, protocolo = 'tcp', puerto = 8883) {
    const d = this.get(deviceId);
    const motivos = [];
    let red = null;
    if (!d) {
      motivos.push(deny('REC-01', `El dispositivo "${deviceId}" no existe`));
    } else {
      if (d.estado !== 'activo') motivos.push(deny('ABAC-ESTADO', `${d.id} está ${d.estado} y no puede operar`));
      const asociada = d.conexiones.find((c) => c.operacion === operacion && c.destino === destino
        && c.protocolo === protocolo && c.puerto === Number(puerto));
      if (!asociada) motivos.push(deny('PERM-DISP', `"${operacion}" hacia ${destino} (${protocolo}/${puerto}) no está entre los permisos asociados a ${d.id}`));
      const target = this.network?.host(destino);
      if (target?.restringido && !d.confiable) {
        motivos.push(deny('ABAC-CONFIANZA', `${d.id} está marcado como no confiable y ${destino} es un recurso restringido`));
      }
      if (this.network) {
        red = this.network.deviceAccess(d.id, destino, protocolo, puerto);
        if (red.decision !== 'PERMITIDO') motivos.push(deny(red.regla, `Red: ${red.motivo}`));
      }
    }
    const r = motivos.length
      ? { ...motivos[0], motivo: motivos.length > 1 ? motivos.map((m) => `[${m.regla}] ${m.motivo}`).join(' | ') : motivos[0].motivo, motivos }
      : { ...allow('PERM-DISP', `${deviceId} puede "${operacion}" hacia ${destino}; red: ${red?.motivo}`), motivos: [] };
    if (r.decision === 'PERMITIDO' && operacion === 'publicar_evento') {
      d.lectura.ultimoEvento = `${operacion} → ${destino} · ${this.clock().toISOString()}`;
      this.save();
    }
    const evento = this.audit.record({
      tipo: r.decision === 'PERMITIDO' ? 'ACCESO_PERMITIDO' : 'ACCESO_DENEGADO',
      identidad: { id: deviceId, nombre: d ? d.nombre : 'Dispositivo desconocido', rol: 'Dispositivo IoT' },
      recurso: destino, operacion: `${operacion} (${protocolo}/${puerto})`, resultado: r.decision,
      motivo: r.motivo,
      regla: r.regla,
    });
    return { ...r, evento: evento.id };
  }

  /** Modificación de los permisos de un dispositivo (solo Administrador). */
  updatePermissions(actor, deviceId, operacion, roles) {
    const recurso = `dispositivo/${deviceId}`;
    let r = checkPermission(actor, 'dispositivos:administrar');
    const d = this.get(deviceId);
    if (r.decision === 'PERMITIDO' && !d) r = deny('REC-01', `El recurso "${deviceId}" no existe`);
    if (r.decision === 'PERMITIDO' && !DEVICE_OPERATIONS[operacion]) r = deny('VAL-OP', `Operación no válida: ${operacion}`);
    if (r.decision === 'PERMITIDO' && (!Array.isArray(roles) || !roles.every((x) => ROLES.includes(x)))) {
      r = deny('VAL-ROL', 'La lista de roles contiene valores no válidos');
    }
    if (r.decision === 'PERMITIDO' && MAINTENANCE_OPS.includes(operacion) && roles.some((x) => ['Estudiante', 'Auditor'].includes(x))) {
      r = deny('SOD-02', 'Mínimo privilegio: estudiantes y auditores no pueden recibir operaciones de mantenimiento');
    }
    if (r.decision !== 'PERMITIDO') {
      this.audit.recordDecision({ user: actor, recurso, operacion: `modificar_permisos:${operacion}`, result: r, administrativa: true });
      return r;
    }
    const anterior = [...(d.permisos[operacion] || [])];
    d.permisos[operacion] = [...new Set(roles)];
    this.save();
    const ok = allow('RBAC-01', `Permiso "${operacion}" de ${deviceId}: [${anterior.join(', ')}] → [${d.permisos[operacion].join(', ')}]`);
    this.audit.record({
      tipo: 'MOD_DISPOSITIVO', user: actor, recurso, operacion: `modificar_permisos:${operacion}`, resultado: 'PERMITIDO',
      motivo: ok.motivo, regla: ok.regla, detalles: { anterior, nuevo: d.permisos[operacion] },
    });
    return ok;
  }

  /** Cambio administrativo de estado o confianza (habilitar/deshabilitar, marcar no confiable). */
  updateDevice(actor, deviceId, cambios) {
    const recurso = `dispositivo/${deviceId}`;
    let r = checkPermission(actor, 'dispositivos:administrar');
    const d = this.get(deviceId);
    if (r.decision === 'PERMITIDO' && !d) r = deny('REC-01', `El recurso "${deviceId}" no existe`);
    const permitidos = { estado: ['activo', 'inactivo', 'deshabilitado'], confiable: [true, false] };
    if (r.decision === 'PERMITIDO') {
      for (const [k, v] of Object.entries(cambios)) {
        if (!permitidos[k] || !permitidos[k].includes(v)) { r = deny('VAL-DISP', `Cambio no permitido: ${k}=${v}`); break; }
      }
    }
    if (r.decision !== 'PERMITIDO') {
      this.audit.recordDecision({ user: actor, recurso, operacion: 'modificar_dispositivo', result: r, administrativa: true });
      return r;
    }
    const anterior = { estado: d.estado, confiable: d.confiable };
    Object.assign(d, cambios);
    this.save();
    const ok = allow('RBAC-01', `${deviceId} actualizado: ${JSON.stringify(cambios)}`);
    this.audit.record({ tipo: 'MOD_DISPOSITIVO', user: actor, recurso, operacion: 'modificar_dispositivo', resultado: 'PERMITIDO', motivo: ok.motivo, regla: ok.regla, detalles: { anterior, nuevo: cambios } });
    return ok;
  }
}
