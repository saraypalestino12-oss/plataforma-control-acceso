// Ensambla los módulos. La interfaz usa una instancia persistente (localStorage);
// las pruebas crean instancias aisladas en memoria con un reloj fijo.

import { createStorage } from './storage.js';
import { AuditLog } from '../modules/audit.js';
import { IoTModule } from '../modules/iot.js';
import { NetworkModule } from '../modules/network.js';
import { Session } from './session.js';
import { IdentityModule } from '../modules/identity.js';
import { AuthorizationEngine } from '../modules/engine.js';
import { ResourceModule } from '../modules/resources.js';

export function createPlatform({ persist = true, clock: baseClock = () => new Date(), prefix } = {}) {
  // Reloj de simulación: permite demostrar las reglas de horario desplazando la hora de TODA la
  // plataforma (como si fuera la hora del servidor). La solicitud no puede fijar su propia hora.
  let offset = 0;
  const clock = () => new Date(baseClock().getTime() + offset);
  const storage = createStorage({ persist, prefix });
  const audit = new AuditLog({ storage, clock });
  const directory = new IdentityModule({ storage, audit, clock });
  const session = new Session({ storage, audit, directory });
  const iot = new IoTModule({ storage, audit, clock });
  const network = new NetworkModule({ storage, audit, devices: iot });
  iot.network = network;
  directory.deviceExists = (id) => Boolean(iot.get(id));
  const engine = new AuthorizationEngine({ storage, audit, clock, network });
  const resources = new ResourceModule({ storage, audit, clock, engine, directory, network });
  engine.resource = (id) => resources.get(id);
  const setSimulatedTime = (iso) => {
    offset = iso ? new Date(iso).getTime() - baseClock().getTime() : 0;
  };
  const simulatedTime = () => offset !== 0;
  return {
    storage, audit, directory, identity: directory, session, iot, network, engine, resources,
    clock, setSimulatedTime, simulatedTime,
  };
}
