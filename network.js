// Parte 8 · Segmentación de red y políticas ACL
// Evalúa comunicaciones simuladas entre equipos con una lista de control de acceso
// ordenada (primera coincidencia gana) y denegación por defecto (ACL-99).

import { clone } from '../core/util.js';
import { checkPermission, allow, deny, identityOf } from '../core/authz.js';
import { SEGMENTS, HOSTS, ACL_RULES } from '../data/seed.js';

export const PROTOCOLS = ['tcp', 'udp', 'icmp'];
export const COMMON_PORTS = { 22: 'SSH', 443: 'HTTPS', 3389: 'RDP', 161: 'SNMP', 8883: 'MQTT/TLS', 389: 'LDAP', 445: 'SMB' };

export class NetworkModule {
  constructor({ storage, audit, devices }) {
    this.storage = storage;
    this.audit = audit;
    this.devices = devices; // para incluir los dispositivos IoT como equipos de la VLAN 40
    this.segments = clone(SEGMENTS);
    this.rules = storage.get('acl', null) || clone(ACL_RULES);
  }

  save() { this.storage.set('acl', this.rules); }

  get hosts() {
    const iot = this.devices.list().map((d) => ({ id: d.id, nombre: d.nombre, vlan: d.vlan, ip: d.ip, iot: true, restringido: d.restringido }));
    return [...HOSTS, ...iot];
  }

  host(id) { return this.hosts.find((h) => h.id === id) || null; }
  segment(vlan) { return this.segments.find((s) => s.vlan === vlan) || null; }

  static matchEndpoint(sel, host, otherHost) {
    switch (sel.tipo) {
      case 'any': return true;
      case 'vlan': return sel.valores.includes(host.vlan);
      case 'host': return sel.valores.includes(host.id);
      case 'misma_vlan': return host.vlan === otherHost.vlan;
      default: return false;
    }
  }

  static matchRule(rule, src, dst, protocolo, puerto) {
    if (!rule.habilitada) return false;
    if (!NetworkModule.matchEndpoint(rule.origen, src, dst)) return false;
    if (!NetworkModule.matchEndpoint(rule.destino, dst, src)) return false;
    if (rule.protocolo !== 'any' && rule.protocolo !== protocolo) return false;
    if (protocolo === 'icmp') return true;
    if (rule.puertos !== 'any' && !rule.puertos.includes(puerto)) return false;
    return true;
  }

  validateFlow({ origen, destino, protocolo, puerto }) {
    const src = this.host(origen);
    const dst = this.host(destino);
    if (!src) return { error: `El equipo de origen "${origen}" no existe` };
    if (!dst) return { error: `El equipo de destino "${destino}" no existe` };
    if (!PROTOCOLS.includes(protocolo)) return { error: `Protocolo no válido: ${protocolo}` };
    let p = null;
    if (protocolo !== 'icmp') {
      p = Number(puerto);
      if (!Number.isInteger(p) || p < 1 || p > 65535) return { error: `Puerto no válido: ${puerto}` };
    }
    return { src, dst, protocolo, puerto: p };
  }

  /** Evaluación pura (sin registrar): devuelve decisión, regla aplicada y la traza de reglas revisadas. */
  evaluateFlow(flow) {
    const v = this.validateFlow(flow);
    if (v.error) return { ...deny('VAL-RED', v.error), traza: [] };
    const traza = [];
    for (const rule of this.rules) {
      const coincide = NetworkModule.matchRule(rule, v.src, v.dst, v.protocolo, v.puerto);
      traza.push({ regla: rule.id, habilitada: rule.habilitada, coincide });
      if (coincide) {
        const motivo = `${rule.id} (${rule.accion}): ${rule.descripcion}`;
        const r = rule.accion === 'permitir' ? allow(rule.id, motivo) : deny(rule.id, motivo);
        return { ...r, traza, origen: v.src, destino: v.dst, protocolo: v.protocolo, puerto: v.puerto };
      }
    }
    // Inalcanzable mientras ACL-99 exista; se mantiene por seguridad (denegar por defecto).
    return { ...deny('DEFAULT', 'Ninguna regla coincide: denegado por defecto'), traza };
  }

  static describeFlow(r, flow) {
    const puerto = flow.protocolo === 'icmp' ? 'icmp' : `${flow.protocolo}/${flow.puerto}`;
    return `${flow.origen} → ${flow.destino} (${puerto})`;
  }

  /** Comunicación originada por un usuario desde su propio equipo (p. ej. P08). */
  userAccess(user, destino, protocolo, puerto) {
    if (!user) {
      const r = deny('AUTH-01', 'No hay una sesión autenticada');
      this.audit.recordDecision({ user, recurso: `red:${destino}`, operacion: `conectar ${protocolo}/${puerto ?? ''}`, result: r });
      return r;
    }
    if (user.estado !== 'activo') {
      const r = deny('ABAC-CUENTA', `La cuenta ${user.id} está en estado "${user.estado}"`);
      this.audit.recordDecision({ user, recurso: `red:${destino}`, operacion: `conectar ${protocolo}/${puerto ?? ''}`, result: r });
      return r;
    }
    const flow = { origen: user.equipo, destino, protocolo, puerto };
    const r = this.evaluateFlow(flow);
    this.audit.recordDecision({
      user, recurso: `red:${destino}`, operacion: `conectar ${NetworkModule.describeFlow(r, flow)}`, result: r,
      detalles: { origen: user.equipo, vlanOrigen: r.origen?.vlan, vlanDestino: r.destino?.vlan },
    });
    return r;
  }

  /** Comunicación originada por un equipo o dispositivo (la usa el módulo IoT). */
  deviceAccess(origen, destino, protocolo, puerto) {
    return this.evaluateFlow({ origen, destino, protocolo, puerto });
  }

  /** Simulación desde la interfaz (requiere permiso red:simular). */
  simulate(actor, flow) {
    const perm = checkPermission(actor, 'red:simular');
    if (perm.decision !== 'PERMITIDO') {
      this.audit.recordDecision({ user: actor, recurso: 'red:simulador', operacion: 'simular', result: perm, administrativa: true });
      return { ...perm, simulada: false };
    }
    const r = this.evaluateFlow(flow);
    this.audit.record({
      tipo: r.decision === 'PERMITIDO' ? 'ACCESO_PERMITIDO' : 'ACCESO_DENEGADO',
      identidad: { id: flow.origen, nombre: `Equipo ${flow.origen} (simulado por ${actor.id})`, rol: 'Equipo de red' },
      recurso: `red:${flow.destino}`,
      operacion: `comunicación ${NetworkModule.describeFlow(r, flow)}`,
      resultado: r.decision, motivo: r.motivo, regla: r.regla,
      detalles: { simuladoPor: identityOf(actor) },
    });
    return { ...r, simulada: true };
  }

  /** Consulta de reglas (requiere red:consultar). */
  listRules(actor) {
    const perm = checkPermission(actor, 'red:consultar');
    return perm.decision === 'PERMITIDO' ? { ...perm, reglas: this.rules } : { ...perm, reglas: [] };
  }

  validateRule(rule) {
    const idOk = /^ACL-\d{2,3}$/.test(rule.id || '');
    if (!idOk) return 'Identificador no válido (formato ACL-NN)';
    if (this.rules.some((r) => r.id === rule.id)) return `Ya existe la regla ${rule.id}`;
    if (!['permitir', 'denegar'].includes(rule.accion)) return 'Acción no válida';
    if (!['any', ...PROTOCOLS].includes(rule.protocolo)) return 'Protocolo no válido';
    const vlans = this.segments.map((s) => s.vlan);
    for (const sel of [rule.origen, rule.destino]) {
      if (!sel || !['any', 'vlan', 'host'].includes(sel.tipo)) return 'Origen o destino no válido';
      if (sel.tipo === 'vlan' && !sel.valores.every((v) => vlans.includes(v))) return 'VLAN inexistente';
      if (sel.tipo === 'host' && !sel.valores.every((h) => this.host(h))) return 'Equipo inexistente';
    }
    if (rule.puertos !== 'any' && !(Array.isArray(rule.puertos) && rule.puertos.every((p) => Number.isInteger(p) && p >= 1 && p <= 65535))) {
      return 'Puertos no válidos';
    }
    if (!rule.descripcion || String(rule.descripcion).length > 160) return 'Descripción obligatoria (máx. 160 caracteres)';
    return null;
  }

  /** Agrega una regla antes de la denegación por defecto (requiere red:administrar). */
  addRule(actor, rule) {
    let r = checkPermission(actor, 'red:administrar');
    if (r.decision === 'PERMITIDO') {
      const error = this.validateRule(rule);
      if (error) r = deny('VAL-ACL', error);
    }
    if (r.decision !== 'PERMITIDO') {
      this.audit.recordDecision({ user: actor, recurso: `acl/${rule.id || 'nueva'}`, operacion: 'agregar_regla', result: r, administrativa: true });
      return r;
    }
    const nueva = { ...clone(rule), habilitada: true };
    const idxDefault = this.rules.findIndex((x) => x.fija);
    this.rules.splice(idxDefault === -1 ? this.rules.length : idxDefault, 0, nueva);
    this.save();
    const ok = allow('RBAC-01', `Regla ${rule.id} agregada antes de ACL-99`);
    this.audit.record({ tipo: 'MOD_POLITICAS', user: actor, recurso: `acl/${rule.id}`, operacion: 'agregar_regla', resultado: 'PERMITIDO', motivo: ok.motivo, regla: ok.regla, detalles: nueva });
    return ok;
  }

  /** Habilita o deshabilita una regla (requiere red:administrar). ACL-99 no puede desactivarse. */
  setRuleEnabled(actor, ruleId, habilitada) {
    let r = checkPermission(actor, 'red:administrar');
    const rule = this.rules.find((x) => x.id === ruleId);
    if (r.decision === 'PERMITIDO' && !rule) r = deny('VAL-ACL', `La regla ${ruleId} no existe`);
    if (r.decision === 'PERMITIDO' && rule.fija && !habilitada) {
      r = deny('ACL-FIJA', 'La denegación por defecto (ACL-99) no puede desactivarse');
    }
    const op = habilitada ? 'habilitar_regla' : 'deshabilitar_regla';
    if (r.decision !== 'PERMITIDO') {
      this.audit.recordDecision({ user: actor, recurso: `acl/${ruleId}`, operacion: op, result: r, administrativa: true });
      return r;
    }
    rule.habilitada = Boolean(habilitada);
    this.save();
    const ok = allow('RBAC-01', `Regla ${ruleId} ${habilitada ? 'habilitada' : 'deshabilitada'}`);
    this.audit.record({ tipo: 'MOD_POLITICAS', user: actor, recurso: `acl/${ruleId}`, operacion: op, resultado: 'PERMITIDO', motivo: ok.motivo, regla: ok.regla });
    return ok;
  }
}
