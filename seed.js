// Datos de demostración. TODOS los usuarios, equipos y direcciones son ficticios.
// No contiene contraseñas ni credenciales: la identidad se simula (ver js/core/session.js).

export const ROLES = ['Administrador', 'Profesor', 'Técnico', 'Estudiante', 'Auditor'];

export const DEPARTMENTS = [
  'Ciencias de la Computación', 'Tecnologías de la Información', 'Soporte Técnico', 'Contraloría Interna',
];

// Nivel de acceso por defecto de cada rol (se reasigna al cambiar de rol: mínimo privilegio).
export const DEFAULT_LEVEL = { Administrador: 3, Profesor: 2, Técnico: 2, Estudiante: 1, Auditor: 2 };

// Identidades ficticias. No hay contraseñas: la autenticación se delega a Microsoft Entra ID
// (sección #11); "upn" es el nombre de usuario en el inquilino de Entra ID (dominio .example, ficticio).
// grupos: en un profesor, los grupos que imparte; en un estudiante, los grupos en que está inscrito (ReBAC).
export const USERS = [
  {
    id: 'U-001', nombre: 'Laura Méndez', upn: 'laura.mendez@lab-fcc.example', rol: 'Administrador',
    departamento: 'Tecnologías de la Información', estado: 'activo', fechaRegistro: '2026-11-02',
    nivelAcceso: 3, equipo: 'ADM-PC-01', grupos: [],
  },
  {
    id: 'U-002', nombre: 'Carlos Ruiz', upn: 'carlos.ruiz@lab-fcc.example', rol: 'Profesor',
    departamento: 'Ciencias de la Computación', estado: 'activo', fechaRegistro: '2026-11-02',
    nivelAcceso: 2, equipo: 'PROF-PC-01', grupos: ['G-CA-01'],
  },
  {
    id: 'U-003', nombre: 'Ana Torres', upn: 'ana.torres@lab-fcc.example', rol: 'Profesor',
    departamento: 'Ciencias de la Computación', estado: 'activo', fechaRegistro: '2026-11-03',
    nivelAcceso: 2, equipo: 'PROF-PC-02', grupos: ['G-CA-02'],
  },
  {
    id: 'U-004', nombre: 'Jorge Salas', upn: 'jorge.salas@lab-fcc.example', rol: 'Técnico',
    departamento: 'Soporte Técnico', estado: 'activo', fechaRegistro: '2026-11-03',
    nivelAcceso: 2, equipo: 'ADM-PC-02', grupos: [],
    dispositivosAsignados: ['IOT-LOCK-01', 'IOT-SENS-01'],
    horario: { inicio: '07:00', fin: '15:00', dias: [1, 2, 3, 4, 5] },
  },
  {
    id: 'U-005', nombre: 'María López', upn: 'maria.lopez@lab-fcc.example', rol: 'Estudiante',
    departamento: 'Ciencias de la Computación', estado: 'activo', fechaRegistro: '2026-11-04',
    nivelAcceso: 1, equipo: 'EST-PC-01', grupos: ['G-CA-01'],
  },
  {
    id: 'U-006', nombre: 'Pedro Gómez', upn: 'pedro.gomez@lab-fcc.example', rol: 'Auditor',
    departamento: 'Contraloría Interna', estado: 'activo', fechaRegistro: '2026-11-04',
    nivelAcceso: 2, equipo: 'ADM-PC-03', grupos: [],
  },
  {
    id: 'U-007', nombre: 'Luis Herrera', upn: 'luis.herrera@lab-fcc.example', rol: 'Estudiante',
    departamento: 'Ciencias de la Computación', estado: 'deshabilitado', fechaRegistro: '2026-11-05',
    nivelAcceso: 1, equipo: 'EST-PC-02', grupos: ['G-CA-02'],
  },
  {
    id: 'U-008', nombre: 'Sofía Ramírez', upn: 'sofia.ramirez@lab-fcc.example', rol: 'Estudiante',
    departamento: 'Ciencias de la Computación', estado: 'activo', fechaRegistro: '2026-11-05',
    nivelAcceso: 1, equipo: 'EST-PC-02', grupos: ['G-CA-02'],
  },
];

// ---------------------------------------------------------------------------
// Parte 7 · Dispositivos IoT simulados (todos en la VLAN 40)
// permisos: operación -> roles que la pueden solicitar (RBAC del dispositivo)
// conexiones: operaciones que el propio dispositivo puede iniciar hacia otros equipos
// ---------------------------------------------------------------------------
export const DEVICE_OPERATIONS = {
  consultar: 'Consultar estado',
  abrir: 'Abrir cerradura',
  cerrar: 'Cerrar cerradura',
  leer: 'Leer lecturas',
  activar: 'Activar dispositivo',
  desactivar: 'Desactivar dispositivo',
  reiniciar: 'Reiniciar dispositivo',
};

// Operaciones de mantenimiento: exigen relación técnico→dispositivo y horario del técnico.
export const MAINTENANCE_OPS = ['activar', 'desactivar', 'reiniciar'];
// Operaciones que no cambian nada: no exigen nivel de acceso.
export const READ_OPS = ['consultar', 'leer'];

const ALL = ['Administrador', 'Profesor', 'Técnico', 'Estudiante', 'Auditor'];

export const DEVICES = [
  {
    id: 'IOT-LOCK-01', nombre: 'Cerradura del Laboratorio 1', tipo: 'Cerradura electrónica',
    ubicacion: 'Edificio CC03 · Laboratorio 1', ip: '10.10.40.11', vlan: 40,
    estado: 'activo', confiable: true, restringido: false, nivelAcceso: 1,
    horarioUso: { inicio: '07:00', fin: '21:00', dias: [1, 2, 3, 4, 5, 6] },
    permisos: {
      consultar: ALL,
      abrir: ['Administrador', 'Profesor', 'Técnico', 'Estudiante'],
      cerrar: ['Administrador', 'Profesor', 'Técnico', 'Estudiante'],
      activar: ['Administrador', 'Técnico'],
      desactivar: ['Administrador', 'Técnico'],
    },
    conexiones: [{ operacion: 'publicar_evento', destino: 'SRV-MON-01', protocolo: 'tcp', puerto: 8883 }],
    lectura: { cerradura: 'cerrada' },
  },
  {
    id: 'IOT-SENS-01', nombre: 'Sensor de la puerta del Laboratorio 1', tipo: 'Sensor de acceso',
    ubicacion: 'Edificio CC03 · Puerta del Laboratorio 1', ip: '10.10.40.12', vlan: 40,
    estado: 'activo', confiable: true, restringido: false, nivelAcceso: 1,
    permisos: {
      consultar: ALL,
      leer: ['Administrador', 'Profesor', 'Técnico', 'Auditor'],
      activar: ['Administrador', 'Técnico'],
      desactivar: ['Administrador', 'Técnico'],
    },
    conexiones: [{ operacion: 'publicar_evento', destino: 'SRV-MON-01', protocolo: 'tcp', puerto: 8883 }],
    lectura: { puerta: 'cerrada', ultimoEvento: 'sin eventos' },
  },
  {
    id: 'IOT-MON-01', nombre: 'Cámara de monitoreo del site', tipo: 'Equipo de monitoreo',
    ubicacion: 'Edificio CC03 · Site de servidores', ip: '10.10.40.13', vlan: 40,
    estado: 'activo', confiable: true, restringido: true, nivelAcceso: 3,
    permisos: {
      consultar: ['Administrador', 'Técnico', 'Auditor'],
      leer: ['Administrador', 'Técnico', 'Auditor'],
      reiniciar: ['Administrador', 'Técnico'],
      activar: ['Administrador', 'Técnico'],
      desactivar: ['Administrador', 'Técnico'],
    },
    conexiones: [{ operacion: 'publicar_evento', destino: 'SRV-MON-01', protocolo: 'tcp', puerto: 8883 }],
    lectura: { grabando: true },
  },
  {
    id: 'IOT-LOCK-02', nombre: 'Cerradura del site de servidores', tipo: 'Cerradura electrónica',
    ubicacion: 'Edificio CC03 · Site de servidores', ip: '10.10.40.14', vlan: 40,
    estado: 'deshabilitado', confiable: true, restringido: true, nivelAcceso: 3,
    permisos: {
      consultar: ['Administrador', 'Técnico', 'Auditor'],
      abrir: ['Administrador', 'Técnico'],
      cerrar: ['Administrador', 'Técnico'],
      activar: ['Administrador', 'Técnico'],
      desactivar: ['Administrador', 'Técnico'],
    },
    conexiones: [{ operacion: 'publicar_evento', destino: 'SRV-MON-01', protocolo: 'tcp', puerto: 8883 }],
    lectura: { cerradura: 'cerrada' },
  },
  {
    id: 'IOT-SENS-02', nombre: 'Sensor de acceso sin firmware verificado', tipo: 'Sensor de acceso',
    ubicacion: 'Edificio CC03 · Pasillo', ip: '10.10.40.15', vlan: 40,
    estado: 'activo', confiable: false, restringido: false, nivelAcceso: 1,
    permisos: {
      consultar: ALL,
      leer: ['Administrador', 'Técnico', 'Auditor'],
      activar: ['Administrador', 'Técnico'],
      desactivar: ['Administrador', 'Técnico'],
    },
    conexiones: [{ operacion: 'publicar_evento', destino: 'SRV-MON-01', protocolo: 'tcp', puerto: 8883 }],
    lectura: { puerta: 'cerrada' },
  },
];

// ---------------------------------------------------------------------------
// Parte 8 · Segmentos de red, equipos y reglas ACL
// ---------------------------------------------------------------------------
export const SEGMENTS = [
  { vlan: 10, nombre: 'Administración', red: '10.10.10.0/24', gateway: '10.10.10.1', color: '#7c3aed' },
  { vlan: 20, nombre: 'Profesores', red: '10.10.20.0/24', gateway: '10.10.20.1', color: '#2563eb' },
  { vlan: 30, nombre: 'Estudiantes', red: '10.10.30.0/24', gateway: '10.10.30.1', color: '#059669' },
  { vlan: 40, nombre: 'Dispositivos IoT', red: '10.10.40.0/24', gateway: '10.10.40.1', color: '#d97706' },
  { vlan: 50, nombre: 'Servidores', red: '10.10.50.0/24', gateway: '10.10.50.1', color: '#dc2626' },
];

// Equipos de usuario y servidores. Los dispositivos IoT se agregan desde DEVICES.
export const HOSTS = [
  { id: 'ADM-PC-01', nombre: 'Estación de administración', vlan: 10, ip: '10.10.10.10' },
  { id: 'ADM-PC-02', nombre: 'Estación de soporte técnico', vlan: 10, ip: '10.10.10.11' },
  { id: 'ADM-PC-03', nombre: 'Estación de auditoría', vlan: 10, ip: '10.10.10.12' },
  { id: 'PROF-PC-01', nombre: 'Equipo de profesor 1', vlan: 20, ip: '10.10.20.10' },
  { id: 'PROF-PC-02', nombre: 'Equipo de profesor 2', vlan: 20, ip: '10.10.20.11' },
  { id: 'EST-PC-01', nombre: 'Equipo de estudiante 1', vlan: 30, ip: '10.10.30.10' },
  { id: 'EST-PC-02', nombre: 'Equipo de estudiante 2', vlan: 30, ip: '10.10.30.11' },
  { id: 'SRV-ACAD-01', nombre: 'Servidor académico (LMS)', vlan: 50, ip: '10.10.50.10', servidor: 'academico' },
  { id: 'SRV-MON-01', nombre: 'Servidor de monitoreo (broker MQTT)', vlan: 50, ip: '10.10.50.20', servidor: 'monitoreo', restringido: true },
  { id: 'SRV-ADM-01', nombre: 'Servidor de administración (directorio y respaldos)', vlan: 50, ip: '10.10.50.30', servidor: 'administracion', restringido: true },
];

// origen/destino: { tipo: 'any' } | { tipo: 'vlan', valores: [n] } | { tipo: 'host', valores: [id] }
// destino especial { tipo: 'misma_vlan' } = tráfico dentro del mismo segmento.
// Se evalúan en orden; gana la primera regla que coincide. ACL-99 es la denegación por defecto.
export const ACL_RULES = [
  { id: 'ACL-01', accion: 'denegar', origen: { tipo: 'vlan', valores: [40] }, destino: { tipo: 'vlan', valores: [40] }, protocolo: 'any', puertos: 'any', descripcion: 'Aislamiento entre dispositivos IoT (un dispositivo comprometido no alcanza a los demás)', habilitada: true },
  { id: 'ACL-02', accion: 'permitir', origen: { tipo: 'any' }, destino: { tipo: 'misma_vlan' }, protocolo: 'any', puertos: 'any', descripcion: 'Tráfico dentro del mismo segmento', habilitada: true },
  { id: 'ACL-10', accion: 'denegar', origen: { tipo: 'vlan', valores: [30] }, destino: { tipo: 'vlan', valores: [10] }, protocolo: 'any', puertos: 'any', descripcion: 'Condición 1: estudiantes sin acceso directo al segmento de administración', habilitada: true },
  { id: 'ACL-11', accion: 'denegar', origen: { tipo: 'vlan', valores: [30] }, destino: { tipo: 'host', valores: ['SRV-ADM-01'] }, protocolo: 'any', puertos: 'any', descripcion: 'Condición 5: equipos de estudiantes sin acceso directo al servidor de administración', habilitada: true },
  { id: 'ACL-12', accion: 'permitir', origen: { tipo: 'vlan', valores: [30] }, destino: { tipo: 'host', valores: ['SRV-ACAD-01'] }, protocolo: 'tcp', puertos: [443], descripcion: 'Estudiantes usan el servicio académico por HTTPS', habilitada: true },
  { id: 'ACL-20', accion: 'denegar', origen: { tipo: 'vlan', valores: [40] }, destino: { tipo: 'vlan', valores: [10] }, protocolo: 'any', puertos: 'any', descripcion: 'Condición 2: IoT no inicia conexiones hacia administración', habilitada: true },
  { id: 'ACL-21', accion: 'denegar', origen: { tipo: 'vlan', valores: [40] }, destino: { tipo: 'host', valores: ['SRV-ADM-01'] }, protocolo: 'any', puertos: 'any', descripcion: 'Condición 2: IoT no alcanza el servidor de administración', habilitada: true },
  { id: 'ACL-22', accion: 'permitir', origen: { tipo: 'vlan', valores: [40] }, destino: { tipo: 'host', valores: ['SRV-MON-01'] }, protocolo: 'tcp', puertos: [8883], descripcion: 'IoT publica telemetría al broker MQTT sobre TLS', habilitada: true },
  { id: 'ACL-30', accion: 'permitir', origen: { tipo: 'vlan', valores: [20] }, destino: { tipo: 'host', valores: ['SRV-ACAD-01'] }, protocolo: 'tcp', puertos: [443, 22], descripcion: 'Condición 3: profesores acceden a los servicios académicos (web y SSH de prácticas)', habilitada: true },
  { id: 'ACL-31', accion: 'permitir', origen: { tipo: 'vlan', valores: [20] }, destino: { tipo: 'host', valores: ['SRV-MON-01'] }, protocolo: 'tcp', puertos: [443], descripcion: 'Profesores consultan el panel de monitoreo del laboratorio', habilitada: true },
  { id: 'ACL-32', accion: 'denegar', origen: { tipo: 'vlan', valores: [20] }, destino: { tipo: 'vlan', valores: [10] }, protocolo: 'any', puertos: 'any', descripcion: 'Profesores sin acceso al segmento de administración', habilitada: true },
  { id: 'ACL-40', accion: 'permitir', origen: { tipo: 'vlan', valores: [10] }, destino: { tipo: 'vlan', valores: [20, 30, 40, 50] }, protocolo: 'tcp', puertos: [22, 443], descripcion: 'Condición 4: administración consulta y gestiona los segmentos a su cargo (SSH/HTTPS)', habilitada: true },
  { id: 'ACL-41', accion: 'permitir', origen: { tipo: 'vlan', valores: [10] }, destino: { tipo: 'vlan', valores: [20, 30, 40, 50] }, protocolo: 'udp', puertos: [161], descripcion: 'Condición 4: monitoreo SNMP desde administración', habilitada: true },
  { id: 'ACL-42', accion: 'permitir', origen: { tipo: 'vlan', valores: [10] }, destino: { tipo: 'vlan', valores: [20, 30, 40, 50] }, protocolo: 'icmp', puertos: 'any', descripcion: 'Condición 4: diagnóstico (ping) desde administración', habilitada: true },
  { id: 'ACL-99', accion: 'denegar', origen: { tipo: 'any' }, destino: { tipo: 'any' }, protocolo: 'any', puertos: 'any', descripcion: 'Denegación por defecto: todo lo no permitido explícitamente', habilitada: true, fija: true },
];

// ---------------------------------------------------------------------------
// Parte 4 · Recursos protegidos y grupos académicos (motor de autorización, sección #10)
// tipo: academico | equipo | servidor. Cada tipo admite un conjunto de operaciones.
// clasificacion: 1 (uso general) – 3 (restringido). vlansPermitidas: ubicación lógica
// desde la que se puede solicitar el recurso (ABAC-05). tecnico: técnico asignado (ReBAC R3).
// grupo: grupo académico al que pertenece el recurso (ReBAC R2). El profesor responsable de un grupo
// es el que lo tiene en su atributo "grupos" (módulo de identidades): una sola fuente de verdad.
// ---------------------------------------------------------------------------
export const GROUPS = [
  { id: 'G-CA-01', nombre: 'Control de Acceso · Sección 01', departamento: 'Ciencias de la Computación' },
  { id: 'G-CA-02', nombre: 'Control de Acceso · Sección 02', departamento: 'Ciencias de la Computación' },
  { id: 'G-TI-01', nombre: 'Redes · Sección 01', departamento: 'Tecnologías de la Información' },
];

export const RESOURCE_TYPES = {
  academico: { nombre: 'Recurso académico', operaciones: ['consultar', 'usar', 'modificar', 'autorizar'] },
  equipo: { nombre: 'Equipo de cómputo', operaciones: ['consultar', 'usar', 'modificar'] },
  servidor: { nombre: 'Servidor', operaciones: ['consultar', 'modificar'] },
};

export const RESOURCE_OPERATIONS = {
  consultar: 'Consultar recurso',
  usar: 'Usar recurso',
  modificar: 'Modificar recurso',
  autorizar: 'Autorizar solicitud de laboratorio',
};

export const RESOURCE_STATES = ['disponible', 'mantenimiento'];

export const RESOURCES = [
  {
    id: 'REC-ACAD-01', nombre: 'Aula virtual de Control de Acceso (G-CA-01)', tipo: 'academico',
    departamento: 'Ciencias de la Computación', grupo: 'G-CA-01', host: 'SRV-ACAD-01',
    clasificacion: 1, vlansPermitidas: [10, 20, 30], tecnico: null, estado: 'disponible',
    descripcion: 'Material, prácticas y entregas del grupo G-CA-01',
  },
  {
    id: 'REC-ACAD-02', nombre: 'Aula virtual de Control de Acceso (G-CA-02)', tipo: 'academico',
    departamento: 'Ciencias de la Computación', grupo: 'G-CA-02', host: 'SRV-ACAD-01',
    clasificacion: 1, vlansPermitidas: [10, 20, 30], tecnico: null, estado: 'disponible',
    descripcion: 'Material, prácticas y entregas del grupo G-CA-02',
  },
  {
    id: 'REC-CAL-01', nombre: 'Calificaciones del grupo G-CA-01', tipo: 'academico',
    departamento: 'Ciencias de la Computación', grupo: 'G-CA-01', host: 'SRV-ACAD-01',
    clasificacion: 2, vlansPermitidas: [10, 20], tecnico: null, estado: 'disponible',
    descripcion: 'Registro de calificaciones; solo lo modifica el profesor responsable',
  },
  {
    id: 'REC-TI-01', nombre: 'Repositorio de prácticas de Redes (G-TI-01)', tipo: 'academico',
    departamento: 'Tecnologías de la Información', grupo: 'G-TI-01', host: 'SRV-ACAD-01',
    clasificacion: 1, vlansPermitidas: [10, 20, 30], tecnico: null, estado: 'disponible',
    descripcion: 'Recurso de otro departamento (prueba de ABAC-01)',
  },
  {
    id: 'REC-PC-01', nombre: 'Equipo de estudiante EST-PC-01', tipo: 'equipo',
    departamento: 'Ciencias de la Computación', grupo: null, host: 'EST-PC-01',
    clasificacion: 1, vlansPermitidas: [10, 30], tecnico: 'U-004', estado: 'disponible',
    horarioUso: { inicio: '07:00', fin: '21:00', dias: [1, 2, 3, 4, 5, 6] },
    descripcion: 'Equipo del Laboratorio 1 asignado al técnico U-004',
  },
  {
    id: 'REC-PC-02', nombre: 'Equipo de estudiante EST-PC-02', tipo: 'equipo',
    departamento: 'Ciencias de la Computación', grupo: null, host: 'EST-PC-02',
    clasificacion: 1, vlansPermitidas: [10, 30], tecnico: null, estado: 'disponible',
    horarioUso: { inicio: '07:00', fin: '21:00', dias: [1, 2, 3, 4, 5, 6] },
    descripcion: 'Equipo del Laboratorio 1 sin técnico asignado',
  },
  {
    id: 'REC-SRV-ACAD', nombre: 'Servidor académico SRV-ACAD-01', tipo: 'servidor',
    departamento: 'Tecnologías de la Información', grupo: null, host: 'SRV-ACAD-01',
    clasificacion: 2, vlansPermitidas: [10], tecnico: 'U-004', estado: 'disponible',
    descripcion: 'Aloja las aulas virtuales (LMS)',
  },
  {
    id: 'REC-SRV-ADM', nombre: 'Servidor de administración SRV-ADM-01', tipo: 'servidor',
    departamento: 'Tecnologías de la Información', grupo: null, host: 'SRV-ADM-01',
    clasificacion: 3, vlansPermitidas: [10], tecnico: null, estado: 'disponible',
    descripcion: 'Directorio y respaldos; recurso restringido',
  },
];
