// Parte 4 · Módulo de recursos protegidos (RF03, sección #10 del reporte)
// Registra y consulta los recursos, y aplica el efecto de las operaciones que el motor de
// autorización permite. Toda operación pasa por el motor: este módulo no decide permisos.

import { clone } from '../core/util.js';
import { checkPermission, allow, deny } from '../core/authz.js';
import {
  RESOURCES, RESOURCE_TYPES, RESOURCE_STATES, GROUPS, DEPARTMENTS, SEGMENTS,
} from '../data/seed.js';

const ID_RE = /^REC-[A-Z0-9-]{2,20}$/;
const NAME_RE = /^[\wÁÉÍÓÚÜÑáéíóúüñ' .,()·-]{3,80}$/;
const CREATE_FIELDS = ['id', 'nombre', 'tipo', 'departamento', 'grupo', 'host', 'clasificacion', 'vlansPermitidas', 'tecnico', 'descripcion'];
const MODIFY_FIELDS = ['estado', 'descripcion'];

export class ResourceModule {
  constructor({ storage, audit, clock = () => new Date(), engine, directory, network }) {
    this.storage = storage;
    this.audit = audit;
    this.clock = clock;
    this.engine = engine;
    this.directory = directory;
    this.network = network;
    this.resources = storage.get('recursos', null) || clone(RESOURCES);
  }

  save() { this.storage.set('recursos', this.resources); }
  // Acceso interno (sin control): lo usa el motor para resolver el recurso de una solicitud.
  get(id) { return this.resources.find((r) => r.id === id) || null; }
  all() { return this.resources; }

  /** RF03 · Consulta: devuelve solo los recursos que el motor permite "consultar" a este usuario. */
  list(actor) {
    const perm = checkPermission(actor, 'recursos:consultar');
    if (perm.decision !== 'PERMITIDO') {
      const ev = this.audit.recordDecision({ user: actor, recurso: 'recursos', operacion: 'listar', result: perm });
      return { ...perm, evento: ev.id, recursos: [] };
    }
    const visibles = this.resources.filter((r) => this.engine.evaluate(actor, { recurso: r.id, operacion: 'consultar' }).decision === 'PERMITIDO');
    const ok = allow('RBAC-REC', `${actor.rol}: ${visibles.length} de ${this.resources.length} recursos visibles tras aplicar ReBAC y ABAC`);
    const ev = this.audit.recordDecision({ user: actor, recurso: 'recursos', operacion: 'listar', result: ok, detalles: { visibles: visibles.map((r) => r.id) } });
    return { ...ok, evento: ev.id, recursos: clone(visibles) };
  }

  /**
   * Solicitud de acceso a un recurso (RF05). La identidad es siempre la de la sesión.
   * @param {object} sol {recurso, operacion, contexto, cambios}
   */
  request(actor, sol = {}) {
    const administrativa = ['modificar', 'autorizar'].includes(sol.operacion);
    if (sol.operacion !== 'modificar') {
      const r = this.engine.decide(actor, sol, { administrativa });
      if (r.decision === 'PERMITIDO') this.applyEffect(actor, this.get(sol.recurso), sol.operacion, r.solicitud.fechaHora);
      return r;
    }
    // Modificación: primero el motor; después la validación de los cambios; un solo evento.
    const r = this.engine.evaluate(actor, sol);
    let final = r;
    let cambios = null;
    if (r.decision === 'PERMITIDO') {
      const v = ResourceModule.validateChanges(sol.cambios);
      if (v.error) final = { ...deny('VAL-REC', v.error), traza: r.traza, solicitud: r.solicitud };
      else cambios = v.cambios;
    }
    if (final.decision !== 'PERMITIDO') {
      const ev = this.audit.recordDecision({
        user: actor, recurso: `recurso/${final.solicitud.recurso || '?'}`, operacion: 'modificar', result: final, administrativa: true,
        detalles: { fechaHora: final.solicitud.fechaHora, contexto: final.solicitud.contexto, traza: final.traza.map((t) => `${t.regla}:${t.estado}`) },
      });
      return { ...final, evento: ev.id };
    }
    const res = this.get(sol.recurso);
    const anterior = Object.fromEntries(Object.keys(cambios).map((k) => [k, res[k]]));
    Object.assign(res, cambios);
    this.save();
    const ev = this.audit.record({
      tipo: 'MOD_RECURSO', user: actor, recurso: `recurso/${res.id}`, operacion: 'modificar', resultado: 'PERMITIDO',
      motivo: `${r.motivo}. Cambios: ${JSON.stringify(cambios)}`, regla: r.regla,
      detalles: { anterior, nuevo: cambios, fechaHora: r.solicitud.fechaHora, contexto: r.solicitud.contexto },
    });
    return { ...r, motivo: `${r.motivo}. Cambios aplicados: ${Object.entries(cambios).map(([k, v]) => `${k}=${v}`).join(', ')}`, evento: ev.id };
  }

  static validateChanges(cambios) {
    if (!cambios || typeof cambios !== 'object' || !Object.keys(cambios).length) return { error: 'No se indicó ningún cambio' };
    for (const k of Object.keys(cambios)) {
      if (!MODIFY_FIELDS.includes(k)) return { error: `Campo no modificable: "${k}"` };
    }
    if ('estado' in cambios && !RESOURCE_STATES.includes(cambios.estado)) return { error: `Estado no válido: ${cambios.estado}` };
    if ('descripcion' in cambios && (typeof cambios.descripcion !== 'string' || cambios.descripcion.length > 160 || /[<>]/.test(cambios.descripcion))) {
      return { error: 'Descripción no válida (máximo 160 caracteres, sin < ni >)' };
    }
    return { cambios: { ...cambios } };
  }

  applyEffect(actor, r, operacion, fechaHora) {
    if (!r) return;
    if (operacion === 'usar') r.ultimoUso = { usuario: actor.id, fecha: fechaHora };
    if (operacion === 'autorizar') r.ultimaAutorizacion = { usuario: actor.id, fecha: fechaHora };
    if (operacion !== 'consultar') this.save();
  }

  /** RF03 · Registro de un recurso protegido (solo Administrador). */
  register(actor, datos = {}) {
    let r = checkPermission(actor, 'recursos:crear');
    if (r.decision === 'PERMITIDO') {
      const error = this.validateNew(datos);
      if (error) r = deny('VAL-REC', error);
    }
    if (r.decision !== 'PERMITIDO') {
      const ev = this.audit.recordDecision({ user: actor, recurso: `recurso/${datos.id || 'nuevo'}`, operacion: 'registrar', result: r, administrativa: true });
      return { ...r, evento: ev.id };
    }
    const nuevo = {
      id: datos.id, nombre: datos.nombre.trim(), tipo: datos.tipo, departamento: datos.departamento,
      grupo: datos.grupo || null, host: datos.host || null, clasificacion: Number(datos.clasificacion),
      vlansPermitidas: [...new Set(datos.vlansPermitidas.map(Number))], tecnico: datos.tecnico || null,
      estado: 'disponible', descripcion: (datos.descripcion || '').trim(),
    };
    this.resources.push(nuevo);
    this.save();
    const ok = allow('RBAC-01', `Recurso ${nuevo.id} registrado (${RESOURCE_TYPES[nuevo.tipo].nombre}, clasificación ${nuevo.clasificacion})`);
    const ev = this.audit.record({ tipo: 'MOD_RECURSO', user: actor, recurso: `recurso/${nuevo.id}`, operacion: 'registrar', resultado: 'PERMITIDO', motivo: ok.motivo, regla: ok.regla, detalles: nuevo });
    return { ...ok, evento: ev.id };
  }

  validateNew(d) {
    for (const k of Object.keys(d)) if (!CREATE_FIELDS.includes(k)) return `Campo no permitido: "${k}"`;
    if (!ID_RE.test(d.id || '')) return 'Identificador no válido (formato REC-XXXX)';
    if (this.get(d.id)) return `Ya existe el recurso ${d.id}`;
    if (!NAME_RE.test(d.nombre || '') || /[<>]/.test(d.nombre)) return 'Nombre no válido (3 a 80 caracteres, sin < ni >)';
    if (!RESOURCE_TYPES[d.tipo]) return `Tipo no válido: ${d.tipo}`;
    if (!DEPARTMENTS.includes(d.departamento)) return 'Departamento no válido';
    if (d.grupo && !GROUPS.some((g) => g.id === d.grupo)) return `Grupo inexistente: ${d.grupo}`;
    if (d.host && !this.network?.host(d.host)) return `Equipo inexistente: ${d.host}`;
    const c = Number(d.clasificacion);
    if (![1, 2, 3].includes(c)) return 'La clasificación debe ser 1, 2 o 3';
    const vlans = SEGMENTS.map((s) => s.vlan);
    if (!Array.isArray(d.vlansPermitidas) || !d.vlansPermitidas.length || !d.vlansPermitidas.every((v) => vlans.includes(Number(v)))) {
      return 'Indique al menos una VLAN válida';
    }
    if (d.tecnico) {
      const t = this.directory?.get(d.tecnico);
      if (!t || t.rol !== 'Técnico') return `${d.tecnico} no es un técnico`;
    }
    if (d.descripcion && (String(d.descripcion).length > 160 || /[<>]/.test(d.descripcion))) return 'Descripción no válida';
    return null;
  }
}
