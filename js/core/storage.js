// Persistencia de la simulación.
// En el navegador usa localStorage; en Node (pruebas) o si no está disponible, memoria.
// IMPORTANTE: localStorage es manipulable por el usuario. Es una simulación académica;
// en producción el estado y la bitácora deben vivir en un servidor con acceso controlado.

export function createStorage({ persist = true, prefix = 'cas-lab:' } = {}) {
  const mem = new Map();
  let ls = null;
  if (persist) {
    try {
      if (typeof localStorage !== 'undefined') {
        localStorage.setItem(`${prefix}__probe`, '1');
        localStorage.removeItem(`${prefix}__probe`);
        ls = localStorage;
      }
    } catch { ls = null; }
  }
  return {
    persistent: Boolean(ls),
    get(key, fallback = null) {
      try {
        const raw = ls ? ls.getItem(prefix + key) : mem.get(key);
        return raw == null ? fallback : JSON.parse(raw);
      } catch { return fallback; }
    },
    set(key, value) {
      const raw = JSON.stringify(value);
      try { if (ls) ls.setItem(prefix + key, raw); else mem.set(key, raw); } catch { mem.set(key, raw); }
    },
    clear() {
      mem.clear();
      if (ls) Object.keys(ls).filter((k) => k.startsWith(prefix)).forEach((k) => ls.removeItem(k));
    },
  };
}
