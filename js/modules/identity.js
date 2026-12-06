// Sección #9 · Módulo de identidades (Parte 3 del proyecto)
// Administra las identidades de la plataforma: registrar, consultar, modificar, activar/desactivar,
// dar de baja, asignar roles y consultar los permisos asociados a cada rol.
//
// Controles:
// - Solo el Administrador modifica identidades o roles (RBAC); cada intento ajeno se deniega y se audita.
// - El Profesor solo consulta a los estudiantes de los grupos que imparte (ReBAC, regla REBAC-PROF).
// - Todo usuario activo puede ver su propio perfil (autoservicio de solo lectura).
// - Separación de responsabilidades: nadie cambia su propio rol ni su propio estado, ni se da de baja
//   a sí mismo, y el sistema nunca se queda sin un Administrador activo.
// - Validación estricta de entradas y lista blanca de campos (evita la asignación masiva de atributos).
// - No se almacena ninguna contraseña: la autenticación se delega a Microsoft Entra ID (sección #11).
//   Cualquier campo con aspecto de credencial se rechaza.

import { clone } from '../core/util.js';
import { checkPermission, allow, deny, ROLE_PERMISSIONS, PERMISSION_LABELS } from '../core/authz.js';
import { USERS, ROLES, DEPARTMENTS, DEFAULT_LEVEL, HOSTS } from '../data/seed.js';

export const ACCOUNT_STATES = ['activo', 'deshabilitado', 'baja'];

const NAME_RE = /^[A-Za-zÁÉÍÓÚÜÑáéíóúüñ' .-]{3,80}$/;
const UPN_RE = /^[a-z0-9._-]{2,40}@lab-fcc\.example$/;
const GROUP_RE = /^G-[A-Z]{2}-\d{2}$/;
const TIME_RE = /^([01]\d|2[0-3]):[0-5]\d$/;
const CREDENTIAL_RE = /pass|contrase|secret|token|hash|credencial|credential|clave/i;

// Campos que acepta cada operación. Todo lo demás se rechaza.
export const CREATE_FIELDS = ['nombre', 'upn', 'rol', 'departamento', 'equipo', 'grupos', 'dispositivosAsignados', 'horario'];
export const UPDATE_FIELDS = ['nombre', 'departamento', 'equipo', 'grupos', 'dispositivosAsignados', 'horario'];
export const USER_HOSTS = HOSTS.filter((h) => !h.servidor).map((h) => h.id);

export class IdentityModule {
  constructor({ storage, audit, clock = () => new Date() }) {
    this.storage = storage;
    this.audit = audit;
    this.clock = clock;
    this.deviceExists = () => true; // lo inyecta la plataforma (módulo IoT)
    this.users = storage.get('usuarios', null) || clone(USERS);
  }

  save() { this.storage.set('usuarios', this.users); }

  // ---- Acceso interno (sin control): lo usan la sesión y los otros módulos para resolver identidades.
  get(id) { return this.users.find((u) => u.id === id) || null; }
  list() { return this.users; }

  activeAdmins() { return this.users.filter((u) => u.rol === 'Administrador' && u.estado === 'activo'); }

  /** Vista pública de una identidad. */
  static publicView(u) {
    const v = {
      id: u.id, nombre: u.nombre, upn: u.upn, rol: u.rol, departamento: u.departamento,
      estado: u.estado, fechaRegistro: u.fechaRegistro, nivelAcceso: u.nivelAcceso, equipo: u.equipo,
      grupos: [...(u.grupos || [])],
    };
    if (u.rol === 'Técnico') {
      v.dispositivosAsignados = [...(u.dispositivosAsignados || [])];
      v.horario = u.horario ? { ...u.horario } : null;
    }
    return v;
  }

  /** ReBAC: ¿el profesor imparte algún grupo en el que está inscrito el estudiante? */
  static teaches(prof, student) {
    return student.rol === 'Estudiante' && (prof.grupos || []).some((g) => (student.grupos || []).includes(g));
  }

  /** ¿Puede "actor" ver a "target"? */
  canView(actor, target) {
    if (!actor) return deny('AUTH-01', 'No hay una sesión autenticada');
    if (actor.estado !== 'activo') return deny('ABAC-CUENTA', `La cuenta ${actor.id} está en estado "${actor.estado}"`);
    if (target && actor.id === target.id) return allow('SELF-01', 'Todo usuario activo puede ver su propio perfil');
    const perm = checkPermission(actor, 'usuarios:consultar');
    if (perm.decision !== 'PERMITIDO') return perm;
    if (!target) return deny('REC-01', 'La identidad solicitada no existe');
    if (actor.rol === 'Profesor') {
      return IdentityModule.teaches(actor, target)
        ? allow('REBAC-PROF', `${target.id} está inscrito en un grupo que imparte ${actor.id}`)
        : deny('REBAC-PROF', `${target.id} no pertenece a ningún grupo que imparta ${actor.id}`);
    }
    return perm;
  }

  /** Consultar usuarios (RF01). Cada rol recibe solo lo que puede ver. */
  query(actor, filtros = {}) {
    const recurso = 'usuarios';
    if (!actor || actor.estado !== 'activo') {
      const r = this.canView(actor, null);
      this.audit.recordDecision({ user: actor, recurso, operacion: 'consultar', result: r });
      return { ...r, usuarios: [] };
    }
    const perm = checkPermission(actor, 'usuarios:consultar');
    let visibles;
    let r;
    if (perm.decision === 'PERMITIDO' && actor.rol !== 'Profesor') {
      visibles = this.users; r = perm;
    } else if (perm.decision === 'PERMITIDO') {
      visibles = this.users.filter((u) => u.id === actor.id || IdentityModule.teaches(actor, u));
      r = allow('REBAC-PROF', `Profesor: solo su perfil y los estudiantes de sus grupos (${(actor.grupos || []).join(', ') || 'ninguno'})`);
    } else {
      visibles = [actor];
      r = allow('SELF-01', 'Sin permiso usuarios:consultar: solo se muestra el perfil propio');
    }
    const q = (filtros.texto || '').trim().toLowerCase();
    const res = visibles.filter((u) => (filtros.incluirBajas || u.estado !== 'baja')
      && (!filtros.rol || u.rol === filtros.rol)
      && (!filtros.estado || u.estado === filtros.estado)
      && (!filtros.departamento || u.departamento === filtros.departamento)
      && (!q || `${u.id} ${u.nombre} ${u.upn}`.toLowerCase().includes(q)));
    this.audit.recordDecision({ user: actor, recurso, operacion: 'consultar', result: r, detalles: { filtros, resultados: res.length } });
    return { ...r, usuarios: res.map(IdentityModule.publicView) };
  }

  /** Consultar una identidad concreta. */
  view(actor, userId) {
    const target = this.get(userId);
    const r = this.canView(actor, target);
    this.audit.recordDecision({ user: actor, recurso: `usuarios/${userId}`, operacion: 'consultar', result: r });
    return { ...r, usuario: r.decision === 'PERMITIDO' ? IdentityModule.publicView(target) : null };
  }

  // ------------------------------------------------------------------ validación
  validateFields(datos, permitidos, { rol } = {}) {
    if (!datos || typeof datos !== 'object' || Array.isArray(datos)) return 'Datos no válidos';
    for (const k of Object.keys(datos)) {
      if (CREDENTIAL_RE.test(k)) return `Campo "${k}" rechazado: la plataforma no almacena credenciales (se usa Microsoft Entra ID)`;
      if (!permitidos.includes(k)) return `Campo no permitido: "${k}"`;
    }
    if ('nombre' in datos && !NAME_RE.test(String(datos.nombre).trim())) return 'Nombre no válido (3 a 80 letras, espacios, punto o guion)';
    if ('upn' in datos) {
      if (!UPN_RE.test(String(datos.upn))) return 'UPN no válido (formato nombre.apellido@lab-fcc.example)';
      if (this.users.some((u) => u.upn === datos.upn)) return `El UPN ${datos.upn} ya está registrado`;
    }
    if ('rol' in datos && !ROLES.includes(datos.rol)) return `Rol no válido: ${datos.rol}`;
    if ('departamento' in datos && !DEPARTMENTS.includes(datos.departamento)) return `Departamento no válido: ${datos.departamento}`;
    if ('equipo' in datos && datos.equipo !== null && !USER_HOSTS.includes(datos.equipo)) return `Equipo no válido: ${datos.equipo}`;
    if ('grupos' in datos && !(Array.isArray(datos.grupos) && datos.grupos.length <= 10 && datos.grupos.every((g) => GROUP_RE.test(g)))) {
      return 'Grupos no válidos (formato G-XX-00, máximo 10)';
    }
    const esTecnico = rol === 'Técnico';
    if ('dispositivosAsignados' in datos) {
      if (!esTecnico) return 'Solo un técnico puede tener dispositivos asignados';
      if (!(Array.isArray(datos.dispositivosAsignados) && datos.dispositivosAsignados.every((d) => this.deviceExists(d)))) return 'Dispositivo asignado inexistente';
    }
    if ('horario' in datos && datos.horario !== null) {
      if (!esTecnico) return 'Solo un técnico tiene horario de mantenimiento';
      const h = datos.horario;
      if (!(h && TIME_RE.test(h.inicio) && TIME_RE.test(h.fin) && h.inicio < h.fin
        && Array.isArray(h.dias) && h.dias.length && h.dias.every((d) => Number.isInteger(d) && d >= 0 && d <= 6))) {
        return 'Horario no válido (HH:MM, inicio < fin, días 0–6)';
      }
    }
    return null;
  }

  denyAndLog(actor, recurso, operacion, r) {
    this.audit.recordDecision({ user: actor, recurso, operacion, result: r, administrativa: true });
    return r;
  }

  nextId() {
    const max = Math.max(0, ...this.users.map((u) => Number(u.id.slice(2)) || 0));
    return `U-${String(max + 1).padStart(3, '0')}`;
  }

  // ------------------------------------------------------------------ operaciones administrativas
  /** 1. Registrar usuario. */
  register(actor, datos) {
    let r = checkPermission(actor, 'usuarios:crear');
    if (r.decision === 'PERMITIDO') {
      const err = this.validateFields(datos, CREATE_FIELDS, { rol: datos?.rol });
      if (err) r = deny('VAL-USR', err);
      else if (!datos.nombre || !datos.upn || !datos.rol || !datos.departamento) r = deny('VAL-USR', 'Faltan campos obligatorios: nombre, upn, rol y departamento');
    }
    if (r.decision !== 'PERMITIDO') return this.denyAndLog(actor, 'usuarios', 'registrar', r);
    const u = {
      id: this.nextId(), nombre: datos.nombre.trim(), upn: datos.upn, rol: datos.rol, departamento: datos.departamento,
      estado: 'activo', fechaRegistro: this.clock().toISOString().slice(0, 10), nivelAcceso: DEFAULT_LEVEL[datos.rol],
      equipo: datos.equipo ?? null, grupos: [...(datos.grupos || [])],
    };
    if (u.rol === 'Técnico') { u.dispositivosAsignados = [...(datos.dispositivosAsignados || [])]; u.horario = datos.horario || null; }
    this.users.push(u);
    this.save();
    const ok = allow('RBAC-01', `Usuario ${u.id} (${u.rol}) registrado`);
    const ev = this.audit.record({ tipo: 'MOD_USUARIO', user: actor, recurso: `usuarios/${u.id}`, operacion: 'registrar', resultado: 'PERMITIDO', motivo: ok.motivo, regla: ok.regla, detalles: IdentityModule.publicView(u) });
    return { ...ok, evento: ev.id, usuario: IdentityModule.publicView(u) };
  }

  /** 3. Modificar información (no cambia rol, estado, id ni fecha de registro). */
  update(actor, userId, cambios) {
    const recurso = `usuarios/${userId}`;
    const target = this.get(userId);
    let r = checkPermission(actor, 'usuarios:modificar');
    if (r.decision === 'PERMITIDO' && (!target || target.estado === 'baja')) r = deny('REC-01', `La identidad ${userId} no existe o está dada de baja`);
    if (r.decision === 'PERMITIDO') {
      const err = this.validateFields(cambios, UPDATE_FIELDS, { rol: target.rol });
      if (err) r = deny('VAL-USR', err);
    }
    if (r.decision !== 'PERMITIDO') return this.denyAndLog(actor, recurso, 'modificar', r);
    const anterior = IdentityModule.publicView(target);
    Object.entries(cambios).forEach(([k, v]) => {
      target[k] = Array.isArray(v) ? [...v] : (v && typeof v === 'object' ? { ...v } : v);
    });
    if (typeof cambios.nombre === 'string') target.nombre = cambios.nombre.trim();
    this.save();
    const ok = allow('RBAC-01', `Usuario ${userId} actualizado: ${Object.keys(cambios).join(', ')}`);
    const ev = this.audit.record({ tipo: 'MOD_USUARIO', user: actor, recurso, operacion: 'modificar', resultado: 'PERMITIDO', motivo: ok.motivo, regla: ok.regla, detalles: { anterior, cambios } });
    return { ...ok, evento: ev.id, usuario: IdentityModule.publicView(target) };
  }

  /** 4. Activar o desactivar una cuenta. */
  setStatus(actor, userId, estado) {
    const recurso = `usuarios/${userId}`;
    const target = this.get(userId);
    const op = estado === 'activo' ? 'activar' : 'desactivar';
    let r = checkPermission(actor, 'usuarios:activar');
    if (r.decision === 'PERMITIDO' && !['activo', 'deshabilitado'].includes(estado)) r = deny('VAL-USR', `Estado no válido: ${estado}`);
    if (r.decision === 'PERMITIDO' && (!target || target.estado === 'baja')) r = deny('REC-01', `La identidad ${userId} no existe o está dada de baja`);
    if (r.decision === 'PERMITIDO' && actor.id === userId) r = deny('SOD-03', 'Separación de responsabilidades: nadie puede cambiar el estado de su propia cuenta');
    if (r.decision === 'PERMITIDO' && estado !== 'activo' && target.rol === 'Administrador' && this.activeAdmins().length <= 1) {
      r = deny('SOD-04', 'No se puede desactivar al último Administrador activo');
    }
    if (r.decision !== 'PERMITIDO') return this.denyAndLog(actor, recurso, op, r);
    const anterior = target.estado;
    target.estado = estado;
    this.save();
    const ok = allow('RBAC-01', `Cuenta ${userId}: ${anterior} → ${estado}`);
    const ev = this.audit.record({ tipo: 'MOD_USUARIO', user: actor, recurso, operacion: op, resultado: 'PERMITIDO', motivo: ok.motivo, regla: ok.regla, detalles: { anterior, nuevo: estado } });
    return { ...ok, evento: ev.id };
  }

  /**
   * Eliminar usuario = baja lógica. La identidad ya no puede iniciar sesión y desaparece de las listas,
   * pero se conserva para que los eventos de auditoría que la mencionan sigan siendo interpretables.
   */
  remove(actor, userId) {
    const recurso = `usuarios/${userId}`;
    const target = this.get(userId);
    let r = checkPermission(actor, 'usuarios:eliminar');
    if (r.decision === 'PERMITIDO' && (!target || target.estado === 'baja')) r = deny('REC-01', `La identidad ${userId} no existe o ya está dada de baja`);
    if (r.decision === 'PERMITIDO' && actor.id === userId) r = deny('SOD-03', 'Separación de responsabilidades: nadie puede darse de baja a sí mismo');
    if (r.decision === 'PERMITIDO' && target.rol === 'Administrador' && target.estado === 'activo' && this.activeAdmins().length <= 1) {
      r = deny('SOD-04', 'No se puede dar de baja al último Administrador activo');
    }
    if (r.decision !== 'PERMITIDO') return this.denyAndLog(actor, recurso, 'eliminar', r);
    const anterior = target.estado;
    target.estado = 'baja';
    this.save();
    const ok = allow('RBAC-01', `Usuario ${userId} dado de baja (baja lógica: la identidad se conserva para la auditoría)`);
    const ev = this.audit.record({ tipo: 'MOD_USUARIO', user: actor, recurso, operacion: 'eliminar', resultado: 'PERMITIDO', motivo: ok.motivo, regla: ok.regla, detalles: { anterior } });
    return { ...ok, evento: ev.id };
  }

  /** 5. Asignar rol. Ajusta el nivel de acceso al del nuevo rol y quita los atributos de técnico si ya no aplica. */
  assignRole(actor, userId, nuevoRol) {
    const recurso = `usuarios/${userId}`;
    const target = this.get(userId);
    let r = checkPermission(actor, 'usuarios:asignar_rol');
    if (r.decision === 'PERMITIDO' && (!target || target.estado === 'baja')) r = deny('REC-01', `La identidad ${userId} no existe o está dada de baja`);
    if (r.decision === 'PERMITIDO' && !ROLES.includes(nuevoRol)) r = deny('VAL-02', `Rol no válido: ${nuevoRol}`);
    if (r.decision === 'PERMITIDO' && actor.id === userId) r = deny('SOD-01', 'Separación de responsabilidades: nadie puede cambiar su propio rol');
    if (r.decision === 'PERMITIDO' && target.rol === 'Administrador' && nuevoRol !== 'Administrador'
      && target.estado === 'activo' && this.activeAdmins().length <= 1) {
      r = deny('SOD-04', 'No se puede quitar el rol al último Administrador activo');
    }
    if (r.decision !== 'PERMITIDO') return this.denyAndLog(actor, recurso, `asignar_rol:${nuevoRol}`, r);
    const anterior = target.rol;
    target.rol = nuevoRol;
    target.nivelAcceso = DEFAULT_LEVEL[nuevoRol];
    if (nuevoRol === 'Técnico') {
      target.dispositivosAsignados = target.dispositivosAsignados || [];
      target.horario = target.horario || null;
    } else {
      delete target.dispositivosAsignados;
      delete target.horario;
    }
    this.save();
    const ok = allow('RBAC-01', `Rol de ${userId} cambiado de ${anterior} a ${nuevoRol}; nivel de acceso ${target.nivelAcceso}`);
    const ev = this.audit.record({ tipo: 'MOD_ROLES', user: actor, recurso, operacion: 'asignar_rol', resultado: 'PERMITIDO', motivo: ok.motivo, regla: ok.regla, detalles: { anterior, nuevo: nuevoRol } });
    return { ...ok, evento: ev.id };
  }

  /** 6. Consultar los permisos de un rol. Administrador y Auditor ven cualquier rol; los demás, solo el suyo. */
  rolePermissions(actor, rol) {
    let r;
    if (!actor) r = deny('AUTH-01', 'No hay una sesión autenticada');
    else if (actor.estado !== 'activo') r = deny('ABAC-CUENTA', `La cuenta ${actor.id} está en estado "${actor.estado}"`);
    else if (!ROLES.includes(rol)) r = deny('VAL-02', `Rol no válido: ${rol}`);
    else if (rol === actor.rol) r = allow('SELF-01', 'Todo usuario puede consultar los permisos de su propio rol');
    else r = checkPermission(actor, 'roles:consultar');
    const ev = this.audit.recordDecision({ user: actor, recurso: `roles/${rol}`, operacion: 'consultar_permisos', result: r });
    return {
      ...r,
      evento: ev.id,
      permisos: r.decision === 'PERMITIDO' ? ROLE_PERMISSIONS[rol].map((p) => ({ permiso: p, descripcion: PERMISSION_LABELS[p] || p })) : [],
    };
  }
}
