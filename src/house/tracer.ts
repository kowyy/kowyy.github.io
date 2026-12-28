// El mural de la planta de paralelismo: un trazado de rayos de verdad, con reflejos y sombras,
// calculado en el navegador. Devuelve los píxeles y lo que ha costado cada fila.
type V = [number, number, number];
const dot = (a: V, b: V) => a[0] * b[0] + a[1] * b[1] + a[2] * b[2];
const add = (a: V, b: V, k = 1): V => [a[0] + b[0] * k, a[1] + b[1] * k, a[2] + b[2] * k];
const unit = (a: V) => add([0, 0, 0], a, 1 / Math.sqrt(dot(a, a)));
const mix = (a: V, b: V, k: number): V => [a[0] + (b[0] - a[0]) * k, a[1] + (b[1] - a[1]) * k, a[2] + (b[2] - a[2]) * k];

const balls: { c: V; r: number; col: V; mirror: number }[] = [
  { c: [0, 0, 4.6], r: 1, col: [255, 170, 84], mirror: 0.3 },
  { c: [-2.05, -0.3, 5.4], r: 0.7, col: [79, 190, 178], mirror: 0.25 },
  { c: [1.75, -0.42, 4], r: 0.58, col: [226, 128, 164], mirror: 0.25 },
];
const SUN = unit([-0.7, 0.8, -0.55]);
let work = 0;

function hit(o: V, d: V) {
  let t = 1e9, n: V = [0, 1, 0], ball = -1;
  balls.forEach((b, i) => {
    work++;
    const oc = add(o, b.c, -1), k = dot(oc, d), q = k * k - dot(oc, oc) + b.r * b.r;
    if (q <= 0) return;
    const s = -k - Math.sqrt(q);
    if (s > 1e-3 && s < t) { t = s; n = unit(add(add(o, d, s), b.c, -1)); ball = i; }
  });
  const f = (-1 - o[1]) / d[1];
  if (f > 1e-3 && f < t) return { t: f, n: [0, 1, 0] as V, ball: -1 };
  return ball < 0 ? null : { t, n, ball };
}
function trace(o: V, d: V, depth: number): V {
  const h = hit(o, d);
  if (!h) return mix([255, 196, 128], [70, 60, 128], Math.min(1, Math.max(0, d[1]) * 2.6));
  const p = add(o, d, h.t), at = add(p, h.n, 1e-3);
  const light = hit(at, SUN) ? 0 : Math.max(0, dot(h.n, SUN));
  if (h.ball < 0) {
    const odd = (Math.floor(p[0] * 0.9) + Math.floor(p[2] * 0.9)) & 1;
    const c = mix([0, 0, 0], odd ? [70, 60, 104] : [226, 214, 196], 0.38 + 0.72 * light);
    return mix(c, [255, 186, 128], Math.min(0.85, h.t * 0.035));
  }
  const b = balls[h.ball], r = add(d, h.n, -2 * dot(d, h.n));
  let c = mix([0, 0, 0], b.col, 0.3 + 0.8 * light);
  if (depth < 2) c = mix(c, trace(at, r, depth + 1), b.mirror);
  return mix(c, [255, 250, 230], light ? Math.max(0, dot(unit(r), SUN)) ** 30 : 0);
}

const BAYER = [0, 8, 2, 10, 12, 4, 14, 6, 3, 11, 1, 9, 15, 7, 13, 5];
export function render(w: number, h: number) {
  const data = new Uint8ClampedArray(w * h * 4), cost: number[] = [];
  for (let j = 0; j < h; j++) {
    work = 0;
    for (let i = 0; i < w; i++) {
      const c = trace([0, 0.35, 0], unit([(i + 0.5 - w / 2) / (w * 0.78), (h / 2 - j - 0.5) / (w * 0.78) - 0.1, 1]), 0);
      // pocos tonos y trama, como el resto de la casa
      const k = (BAYER[(j % 4) * 4 + (i % 4)] / 16 - 0.5) * 20;
      c.forEach((v, q) => (data[(j * w + i) * 4 + q] = Math.round((v + k) / 24) * 24));
      data[(j * w + i) * 4 + 3] = 255;
    }
    cost.push(work);
  }
  return { data, cost };
}
