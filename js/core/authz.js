// Permisos RBAC de la plataforma (matriz de acceso, sección #7 del reporte).
// Los permisos de recursos, solicitudes y políticas los evalúa el motor de autorización
// (js/modules/engine.js, Parte 4), que además aplica las reglas ReBAC y ABAC.
// Ningún rol tiene "auditoria:modificar" ni "auditoria:eliminar": la bitácora es de solo anexado.

export const ROLE_PERMISSIONS = {
  Administrador: [
    'usuarios:consultar', 'usuarios:crear', 'usuarios:modificar', 'usuarios:eliminar',
    'usuarios:activar', 'usuarios:asignar_rol', 'roles:consultar',
    'dispositivos:consultar', 'dispositivos:administrar',
    'red:consultar', 'red:simular', 'red:administrar',
    'auditoria:consultar', 'auditoria:exportar',
    'recursos:consultar', 'recursos:usar', 'recursos:modificar', 'recursos:crear',
    'solicitudes:autorizar', 'politicas:consultar', 'politicas:modificar',
  ],
  // usuarios:consultar del Profesor queda acotado por ReBAC: solo los estudiantes de los grupos que imparte.
  // Sin acceso a políticas globales ni a la auditoría (sección #6).
  // Sus permisos sobre recursos quedan acotados por ReBAC R2: solo los recursos de los grupos que imparte.
  Profesor: [
    'usuarios:consultar', 'dispositivos:consultar',
    'recursos:consultar', 'recursos:usar', 'recursos:modificar', 'solicitudes:autorizar',
  ],
  // El Técnico consulta y simula las ACL para diagnosticar conectividad, pero no las modifica.
  // recursos:modificar del Técnico queda acotado por ReBAC R3 (equipos asignados) y su horario (ABAC-02).
  Técnico: ['dispositivos:consultar', 'red:consultar', 'red:simular', 'recursos:consultar', 'recursos:modificar'],
  // El Estudiante consulta y usa solo recursos de su departamento (ABAC-01).
  Estudiante: ['dispositivos:consultar', 'recursos:consultar', 'recursos:usar'],
  // El Auditor tiene acceso de solo lectura a usuarios, roles, red y auditoría.
  Auditor: [
    'usuarios:consultar', 'roles:consultar',
    'dispositivos:consultar', 'red:consultar', 'red:simular',
    'auditoria:consultar', 'auditoria:exportar',
    'recursos:consultar', 'politicas:consultar',
  ],
};

export const PERMISSION_LABELS = {
  'usuarios:consultar': 'Consultar usuarios',
  'usuarios:crear': 'Registrar usuarios',
  'usuarios:modificar': 'Modificar información de usuarios',
  'usuarios:eliminar': 'Dar de baja usuarios',
  'usuarios:activar': 'Activar o desactivar cuentas',
  'usuarios:asignar_rol': 'Asignar roles',
  'roles:consultar': 'Consultar los permisos de cualquier rol',
  'dispositivos:consultar': 'Consultar dispositivos',
  'dispositivos:administrar': 'Modificar permisos y estado de dispositivos',
  'red:consultar': 'Consultar segmentos y reglas ACL',
  'red:simular': 'Simular comunicaciones entre segmentos',
  'red:administrar': 'Modificar reglas ACL',
  'auditoria:consultar': 'Consultar la bitácora de auditoría',
  'auditoria:exportar': 'Exportar la bitácora',
  'recursos:consultar': 'Consultar recursos protegidos',
  'recursos:usar': 'Usar recursos protegidos',
  'recursos:modificar': 'Modificar recursos protegidos',
  'recursos:crear': 'Registrar recursos protegidos',
  'solicitudes:autorizar': 'Autorizar solicitudes de laboratorio',
  'politicas:consultar': 'Consultar las políticas de autorización',
  'politicas:modificar': 'Habilitar o deshabilitar políticas de autorización',
};

/** Resultado estándar de una decisión. */
export const allow = (regla, motivo) => ({ decision: 'PERMITIDO', regla, motivo });
export const deny = (regla, motivo) => ({ decision: 'DENEGADO', regla, motivo });

/**
 * Comprobaciones comunes antes de cualquier operación protegida:
 * 1) hay sesión, 2) la cuenta está activa, 3) el rol tiene el permiso.
 * Si no hay regla que lo permita, se deniega (denegar por defecto).
 */
export function checkPermission(user, permiso) {
  if (!user) return deny('AUTH-01', 'No hay una sesión autenticada');
  if (user.estado !== 'activo') return deny('ABAC-CUENTA', `La cuenta ${user.id} está en estado "${user.estado}"`);
  const perms = ROLE_PERMISSIONS[user.rol];
  if (!perms) return deny('RBAC-00', `El rol "${user.rol}" no existe en la matriz de acceso`);
  if (!perms.includes(permiso)) return deny('RBAC-01', `El rol ${user.rol} no tiene el permiso "${permiso}"`);
  return allow('RBAC-01', `El rol ${user.rol} tiene el permiso "${permiso}"`);
}

export const identityOf = (user) => (user
  ? { id: user.id, nombre: user.nombre, rol: user.rol }
  : { id: 'anónimo', nombre: 'Sin sesión', rol: '—' });
