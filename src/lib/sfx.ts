// Sonidos de la interfaz, sintetizados con Web Audio (sin archivos):
// - pop(): clic corto y redondo al pulsar un botón.
// - paper(): papel que se despliega al abrir una sección o una página.
// El silencio se guarda en localStorage ("sfx" = "off") y vale para toda la web.

const KEY = "sfx";
let ctx: AudioContext | null = null;
let master: GainNode | null = null;
let noiseBuf: AudioBuffer | null = null;

export const isMuted = () => {
  try {
    return localStorage.getItem(KEY) === "off";
  } catch {
    return false;
  }
};

export function setMuted(m: boolean) {
  try {
    if (m) localStorage.setItem(KEY, "off");
    else localStorage.removeItem(KEY);
  } catch {}
  document.documentElement.toggleAttribute("data-muted", m);
}

function audio() {
  if (!ctx) {
    const C = window.AudioContext ?? (window as any).webkitAudioContext;
    if (!C) return null;
    ctx = new C() as AudioContext;
    master = ctx.createGain();
    master.gain.value = 0.55;
    master.connect(ctx.destination);
    // 1 s de ruido blanco, reutilizable
    noiseBuf = ctx.createBuffer(1, ctx.sampleRate, ctx.sampleRate);
    const d = noiseBuf.getChannelData(0);
    for (let i = 0; i < d.length; i++) d[i] = Math.random() * 2 - 1;
  }
  if (ctx.state === "suspended") ctx.resume();
  return ctx;
}

const rnd = (a: number, b: number) => a + Math.random() * (b - a);

/** Ráfaga de ruido filtrado con envolvente rápida. */
function grain(c: AudioContext, t: number, dur: number, peak: number, type: BiquadFilterType, freq: number, q = 1) {
  const src = c.createBufferSource();
  src.buffer = noiseBuf;
  const f = c.createBiquadFilter();
  f.type = type;
  f.frequency.value = freq;
  f.Q.value = q;
  const g = c.createGain();
  g.gain.setValueAtTime(0.0001, t);
  g.gain.exponentialRampToValueAtTime(peak, t + Math.min(0.004, dur / 3));
  g.gain.exponentialRampToValueAtTime(0.0001, t + dur);
  src.connect(f).connect(g).connect(master!);
  src.start(t, Math.random() * 0.8);
  src.stop(t + dur + 0.02);
  return { f, g };
}

export function pop() {
  if (isMuted()) return;
  const c = audio();
  if (!c) return;
  const t = c.currentTime + 0.005;
  // cuerpo: seno que cae de tono muy deprisa (la "burbuja")
  const o = c.createOscillator();
  o.type = "sine";
  const f0 = rnd(560, 640);
  o.frequency.setValueAtTime(f0, t);
  o.frequency.exponentialRampToValueAtTime(f0 * 0.32, t + 0.075);
  const g = c.createGain();
  g.gain.setValueAtTime(0.0001, t);
  g.gain.exponentialRampToValueAtTime(0.5, t + 0.003);
  g.gain.exponentialRampToValueAtTime(0.0001, t + 0.11);
  o.connect(g).connect(master!);
  o.start(t);
  o.stop(t + 0.13);
  // ataque: un tic seco y brillante
  grain(c, t, 0.012, 0.18, "highpass", 3500);
}

export function paper() {
  if (isMuted()) return;
  const c = audio();
  if (!c) return;
  const t = c.currentTime + 0.005;
  const len = rnd(0.3, 0.38);
  // roce de fondo: ruido cuyo filtro se abre mientras el papel se despliega
  const swish = grain(c, t, len, 0.12, "bandpass", 900, 0.7);
  swish.f.frequency.setValueAtTime(700, t);
  swish.f.frequency.exponentialRampToValueAtTime(3200, t + len * 0.7);
  swish.g.gain.cancelScheduledValues(t);
  swish.g.gain.setValueAtTime(0.0001, t);
  swish.g.gain.exponentialRampToValueAtTime(0.12, t + len * 0.35);
  swish.g.gain.exponentialRampToValueAtTime(0.0001, t + len);
  // crujidos: granitos sueltos, más densos al principio
  const n = 9 + Math.floor(Math.random() * 5);
  for (let i = 0; i < n; i++) {
    const at = t + len * Math.pow(i / n, 1.4) + rnd(0, 0.015);
    grain(c, at, rnd(0.008, 0.03), rnd(0.05, 0.16) * (1 - (i / n) * 0.6), "bandpass", rnd(2200, 6000), rnd(1.5, 4));
  }
  // el "plac" final cuando el papel queda abierto
  grain(c, t + len * 0.8, 0.05, 0.1, "lowpass", 1400);
}

/** Va a otra página con el sonido del papel; espera un poco para que se oiga. */
export function openPage(href: string) {
  paper();
  setTimeout(() => (location.href = href), isMuted() ? 0 : 140);
}

/**
 * Engancha los sonidos a toda la página: pop en botones, papel al abrir un
 * <details> o al ir a otra página de la web (se retrasa un poco la navegación
 * para que el sonido se oiga).
 */
export function installSfx() {
  setMuted(isMuted());
  const BUTTONS = "button, [role=button], input[type=checkbox], input[type=radio], select";

  // pointerdown suena antes que click: el pop se siente inmediato
  document.addEventListener("pointerdown", (e) => {
    if (e.button !== 0) return;
    const el = (e.target as Element).closest?.(BUTTONS);
    if (el && !(el as HTMLButtonElement).disabled && !el.closest("[data-sfx]")) pop();
  });
  // teclado (Enter / Espacio): click con detail 0
  document.addEventListener("click", (e) => {
    const el = (e.target as Element).closest?.(BUTTONS);
    if (e.detail === 0 && el && !el.closest("[data-sfx]")) pop();
  });

  // <details>: papel al abrir, pop al cerrar (salvo con data-sfx, p. ej. las preguntas de repaso)
  document.addEventListener("click", (e) => {
    const s = (e.target as Element).closest?.("summary");
    const d = s?.parentElement;
    if (d instanceof HTMLDetailsElement && !d.closest("[data-sfx]")) (d.open ? pop : paper)();
  });

  // Enlaces: a otra página de la web, papel; dentro de la misma (#), pop.
  document.addEventListener("click", (e) => {
    const a = (e.target as Element).closest?.("a[href]") as HTMLAnchorElement | null;
    // data-sfx: el elemento pone su propio sonido (p. ej. el visor de imágenes)
    if (!a || a.closest("[data-sfx]") || e.button !== 0 || e.metaKey || e.ctrlKey || e.shiftKey || e.altKey) return;
    if (a.target && a.target !== "_self") return;
    if (a.hasAttribute("download") || a.origin !== location.origin) return;
    if (a.pathname === location.pathname && a.search === location.search) {
      if (a.hash) pop();
      return;
    }
    // Si otro script ya lleva la navegación (transición pixelada), solo suena.
    if (e.defaultPrevented || isMuted()) return paper();
    e.preventDefault();
    openPage(a.href);
  });
}
