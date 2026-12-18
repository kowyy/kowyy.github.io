// Transición entre páginas: la pantalla se llena de bloques de píxeles al salir
// y se vacía al llegar. Cada bloque se enciende en un momento distinto: un poco
// al azar y un poco según la distancia al punto de origen (el objeto pulsado),
// así la cobertura crece de forma continua, sin saltos.
//
// La página de destino sabe que viene de una transición por sessionStorage:
// el script en línea de Base.astro pone html.wipe-in antes de pintar (una capa
// opaca en CSS) y wipeIn() la sustituye por el canvas y la disuelve.

const CELL = 22; // px de pantalla por bloque
const INK = [0x1a, 0x16, 0x26];
const SPARK = [0xff, 0xb3, 0x5c]; // borde del frente: bloques ámbar sueltos
const KEY = "pixel-wipe";

let current: HTMLCanvasElement | null = null;

function layer(ox: number, oy: number) {
  current?.remove();
  const cols = Math.ceil(innerWidth / CELL) + 1;
  const rows = Math.ceil(innerHeight / CELL) + 1;
  const cv = document.createElement("canvas");
  cv.width = cols;
  cv.height = rows;
  cv.setAttribute("aria-hidden", "true");
  Object.assign(cv.style, {
    position: "fixed",
    left: "0",
    top: "0",
    width: `${cols * CELL}px`,
    height: `${rows * CELL}px`,
    imageRendering: "pixelated",
    zIndex: "1000",
    pointerEvents: "none",
  });
  // umbral de cada bloque: 0 = primero en aparecer, 1 = último
  const th = new Float32Array(cols * rows);
  // solo algunos bloques del frente chispean en ámbar; el resto pasa directo a tinta
  const spark = Uint8Array.from({ length: cols * rows }, () => (Math.random() < 0.4 ? 1 : 0));
  const cx = ox / CELL, cy = oy / CELL;
  const far = Math.max(Math.hypot(cx, cy), Math.hypot(cols - cx, cy), Math.hypot(cx, rows - cy), Math.hypot(cols - cx, rows - cy));
  for (let j = 0; j < rows; j++)
    for (let i = 0; i < cols; i++) th[j * cols + i] = 0.55 * (Math.hypot(i - cx, j - cy) / far) + 0.45 * Math.random();
  const ctx = cv.getContext("2d")!;
  const img = ctx.createImageData(cols, rows);
  const paint = (covered: (t: number) => 0 | 1 | 2) => {
    const d = img.data;
    for (let k = 0; k < th.length; k++) {
      let v = covered(th[k]);
      if (v === 2 && !spark[k]) v = 1;
      const col = v === 2 ? SPARK : INK;
      d[k * 4] = col[0];
      d[k * 4 + 1] = col[1];
      d[k * 4 + 2] = col[2];
      d[k * 4 + 3] = v ? 255 : 0;
    }
    ctx.putImageData(img, 0, 0);
  };
  current = cv;
  return { cv, paint };
}

const easeInOut = (x: number) => (x < 0.5 ? 2 * x * x : 1 - (-2 * x + 2) ** 2 / 2);
const BAND = 0.04;

function run(duration: number, step: (p: number) => void) {
  return new Promise<void>((done) => {
    const t0 = performance.now();
    const tick = (now: number) => {
      const x = Math.min(1, (now - t0) / duration);
      step(easeInOut(x));
      if (x < 1) requestAnimationFrame(tick);
      else done();
    };
    requestAnimationFrame(tick);
  });
}

/** Cubre la pantalla desde (x, y). Deja la capa puesta: la página se va a cambiar. */
export function wipeOut(x = innerWidth / 2, y = innerHeight / 2, duration = 520) {
  const { cv, paint } = layer(x, y);
  paint(() => 0);
  document.body.append(cv);
  // p va de 0 a 1 + BAND para que al final no quede ningún bloque ámbar
  return run(duration, (p) => {
    const q = p * (1 + BAND);
    paint((t) => (q >= t + BAND ? 1 : q >= t ? 2 : 0));
  });
}

/** Llamar antes de navegar: la página siguiente empezará cubierta y se destapará. */
export function markWipe() {
  try {
    sessionStorage.setItem(KEY, "1");
  } catch {}
}

/** Destapa la página si viene de una transición (html.wipe-in). */
export function wipeIn(duration = 560) {
  const html = document.documentElement;
  if (!html.classList.contains("wipe-in")) return;
  // si el script llega tarde, la capa CSS ya se ha apartado sola: no volver a tapar
  if (performance.now() > 1500) return html.classList.remove("wipe-in");
  const { cv, paint } = layer(innerWidth / 2, innerHeight / 2);
  paint(() => 1);
  document.body.append(cv);
  html.classList.remove("wipe-in");
  run(duration, (p) => {
    const q = p * (1 + BAND);
    paint((t) => (q < t ? 1 : q < t + BAND ? 2 : 0));
  }).then(() => {
    cv.remove();
    if (current === cv) current = null;
  });
}

/** Al volver con el botón Atrás (bfcache) la capa de salida seguiría puesta. */
export function clearWipe() {
  current?.remove();
  current = null;
}
