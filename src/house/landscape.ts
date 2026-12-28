// Piezas del paisaje: cielo tramado, nubes, montañas, colinas, árboles y matas.
// La luz viene de arriba a la derecha, que es donde están el sol y la luna.
import { disc, px, r, rng } from "./kit";

/** Cuatro tonos, del más oscuro al más claro */
export type Tones = readonly [string, string, string, string];
const BAYER = [0, 8, 2, 10, 12, 4, 14, 6, 3, 11, 1, 9, 15, 7, 13, 5];
/** Trama ordenada de 4 × 4: enciende una proporción `v` de los píxeles */
export const dither = (x: number, y: number, v: number) => v * 16 > BAYER[(y & 3) * 4 + (x & 3)];
/** Ruido fijo por casilla, de 0 a 1 */
export function grain(x: number, y: number, k = 0) {
  let h = Math.imul(x | 0, 374761393) ^ Math.imul(y | 0, 668265263) ^ Math.imul(k, 2147483647);
  h = Math.imul(h ^ (h >>> 13), 1274126177);
  return ((h ^ (h >>> 16)) >>> 0) / 2 ** 32;
}

/** Cielo a franjas anchas que se funden con trama. */
export function skyBands(w: number, h: number, cols: readonly string[]) {
  const band = h / cols.length;
  for (let y = 0; y < h; y++) {
    const f = y / band, i = Math.min(cols.length - 1, Math.floor(f)), v = Math.min(1, Math.max(0, (f - i - 0.62) / 0.38));
    r(0, y, w, 1, cols[i]);
    if (v && cols[i + 1]) for (let x = 0; x < w; x++) if (dither(x, y, v)) px(x, y, cols[i + 1]);
  }
}

/** Cúmulos: [desplazamiento, altura, radio] de cada bulto sobre una base plana */
const CLOUDS: [number, number, number][][] = [
  [[6, 2, 4], [13, 5, 6], [22, 7, 8], [32, 4, 6], [40, 2, 4]],
  [[5, 1, 3], [11, 4, 5], [19, 3, 5], [27, 1, 3]],
  [[5, 2, 4], [14, 6, 7], [24, 4, 5], [31, 6, 6], [41, 3, 5], [49, 1, 3]],
];
export const CLOUD_W = 56, CLOUD_H = 20;
/** Una nube en una casilla de 56 × 20, con la base en la fila 16 */
export function cloud(kind: number, C: Tones) {
  const puffs = CLOUDS[kind % CLOUDS.length], base = 16;
  for (let y = 0; y <= base; y++)
    for (let x = 0; x < CLOUD_W; x++) {
      // manda el bulto de delante que cubre el píxel
      let best = -9;
      for (const [cx, up, rad] of puffs) {
        const dx = (x - cx) / (rad + 0.4), dy = (y - (base - 1 - up)) / (rad + 0.4);
        if (dx * dx + dy * dy <= 1) best = Math.max(best, dx * 0.45 - dy * 0.9);
      }
      if (best === -9) continue;
      const low = (y - base + 5) / 5; // la panza, en sombra
      const v = best - Math.max(0, low) * 0.9;
      px(x, y, v > 0.42 ? C[3] : v > -0.1 ? C[2] : v > -0.75 ? C[1] : C[0]);
    }
}

export interface Rock { lit: string; mid: string; shade: string; deep: string; snow: string; snowMid: string; snowShade: string }
/** Montaña con perfil roto, arista que serpentea, contrafuertes a los dos lados y neveros. */
export function mountain(cx: number, top: number, base: number, C: Rock, seed: number, snow: number) {
  const rand = rng(seed); rand();
  const SLOPES = [0.35, 0.8, 1.2, 1.5, 2.1];
  let left = cx - 0.4, right = cx + 0.4, ridge = cx, kl = 0.7, kr = 0.7, drift = 0;
  let nl = 3, nr = 2, nd = 3, next = 4, side = 1;
  const spurs: { x: number; side: number; k: number; w: number; max: number }[] = [];
  for (let y = top; y < base; y++) {
    const d = y - top;
    if (!nl--) { kl = SLOPES[(rand() * 5) | 0]; nl = 1 + ((rand() * 4) | 0); }
    if (!nr--) { kr = SLOPES[(rand() * 5) | 0]; nr = 1 + ((rand() * 4) | 0); }
    if (!nd--) { drift = (rand() - 0.5) * 1.5; nd = 2 + ((rand() * 4) | 0); }
    if (d) { left -= kl; right += kr; ridge += drift; }
    ridge = Math.max(left + (right - left) * 0.3, Math.min(left + (right - left) * 0.66, ridge));
    if (d === next) {
      spurs.push({ x: ridge, side, k: 0.55 + rand() * 0.5, w: 0, max: 3 + rand() * 7 });
      side = -side;
      next += 4 + ((rand() * 5) | 0);
    }
    for (const s of spurs) { s.x += s.side * s.k + (rand() - 0.5) * 0.7; s.w = Math.min(s.max, s.w + 0.42); }
    const x0 = Math.round(left), x1 = Math.round(right);
    for (let x = x0; x <= x1; x++) {
      // 3: al sol · 2: media luz · 1: sombra · 0: grieta
      let tone = x > ridge ? 3 : 1;
      for (const s of spurs) {
        const q = x - s.x;
        if (s.side > 0) { if (q <= 0 && q > -s.w && x > ridge) tone = q > -1 ? 1 : 2; }
        else if (q >= 0 && q < s.w && x <= ridge) tone = q < s.w * 0.55 ? 2 : 1;
        else if (q < 0 && q >= -1 && x <= ridge) tone = 0;
      }
      if (x === x0 && d > 2) tone = Math.max(0, tone - 1);
      // la nieve acaba en lenguas que bajan por las canales
      const tongue = grain(x >> 1, seed, 3) * 9 + grain(x >> 3, seed, 5) * 8 + (tone === 2 ? 5 : 0);
      const white = d < snow - 6 + tongue;
      px(x, y, white ? [C.snowShade, C.snowShade, C.snowMid, C.snow][tone] : [C.deep, C.shade, C.mid, C.lit][tone]);
    }
  }
}

/** Bulto de hojas: esfera con la luz a la derecha y racimos de dos píxeles. */
export function leaves(cx: number, cy: number, rad: number, T: Tones, k = 0) {
  for (let j = -rad - 1; j <= rad; j++)
    for (let i = -rad - 1; i <= rad + 1; i++) {
      const g = grain((cx + i) >> 1, cy + j, k), q = Math.hypot(i, j * 1.12) / (rad + 0.3 + (g - 0.5) * 1.5);
      if (q > 1) continue;
      const v = (i * 0.55 - j * 0.85) / (rad + 0.5) + (g - 0.5) * 0.55;
      px(cx + i, cy + j, v > 0.68 ? T[3] : v > 0.2 ? T[2] : v > -0.5 ? T[1] : T[0]);
    }
}

/** Árbol de hoja: tronco con ramas y copa hecha de bultos, de atrás adelante. */
export function oak(x: number, g: number, h: number, T: Tones, bark: Tones, seed: number) {
  const rad = Math.max(3, Math.round(h * 0.24)), top = g - h + rad, w = h > 22 ? 3 : 2;
  const s = (k: number) => Math.round((grain(seed, k, 9) - 0.5) * 2);
  r(x - 1, g - h * 0.5, w, h * 0.5, bark[1]); r(x - 2 + w, g - h * 0.5, 1, h * 0.5, bark[2]);
  px(x - 2, g - 1, bark[1]); px(x - 1 + w, g - 1, bark[2]);
  for (let i = 0; i < rad; i++) { px(x - 1 - i, g - h * 0.38 - i * 0.7, bark[0]); px(x + w - 2 + i, g - h * 0.42 - i * 0.7, bark[1]); }
  const low = top + Math.round(rad * 1.15);
  leaves(x - rad - 1, low + s(1), Math.max(2, rad - 1), T, seed);
  leaves(x + rad + 1, low + s(2), Math.max(2, rad - 1), T, seed + 1);
  leaves(x - Math.round(rad * 0.6), top + Math.round(rad * 0.4), rad, T, seed + 2);
  leaves(x + Math.round(rad * 0.7), top + Math.round(rad * 0.5) + s(3), rad, T, seed + 3);
  leaves(x + s(4), low + 1, rad, T, seed + 4);
  leaves(x + s(5), top, rad, T, seed + 5);
}

/** Abeto: pisos de ramas caídas, cada uno con la sombra del de encima. */
export function fir(x: number, g: number, h: number, T: Tones, trunk: string, seed: number) {
  const n = Math.max(3, Math.round(h / 5)), y0 = g - h, body = h - 3, step = body / n;
  r(x, g - 4, h > 20 ? 2 : 1, 4, trunk);
  r(x, y0 - 1, 1, 4, T[1]);
  for (let k = 0; k < n; k++) {
    const a = Math.round(y0 + k * step), b = Math.round(y0 + (k + 1) * step) + 1;
    const wide = 1.4 + ((k + 1) / n) * h * 0.24, l = wide * (0.8 + grain(seed, k, 1) * 0.35), q = wide * (0.8 + grain(seed, k, 2) * 0.35);
    for (let y = a; y <= b; y++) {
      const u = 0.3 + (0.7 * (y - a)) / (b - a), wl = Math.round(l * u), wr = Math.round(q * u), last = y === b;
      for (let i = -wl; i <= wr; i++) {
        if (last && (i + k) % 3 === 0) continue; // puntas que cuelgan
        const v = i / Math.max(1, wr), f = grain(x + i, y, seed);
        const tone = y === a && k ? 0 : i < -wl * 0.35 ? (f > 0.75 ? 1 : 0) : v > 0.45 ? (f > 0.7 ? 3 : 2) : f > 0.8 ? 2 : 1;
        px(x + i, y, T[tone]);
      }
    }
  }
}

/** Colina: perfil con el borde iluminado, prados tramados y arbolitos lejanos. */
export function hill(w: number, base: number, top: (x: number) => number, T: Tones, wood: Tones, ox: number, seed: number, woods: number) {
  for (let x = 0; x < w; x++) {
    const y0 = top(x), u = x - ox;
    r(x, y0, 1, base - y0, T[1]);
    px(x, y0, T[3]); px(x, y0 + 1, T[2]);
    for (let y = y0 + 2; y < base; y++) {
      // prados: manchas alargadas que siguen la ladera
      const m = Math.sin(u * 0.05 + seed) + Math.sin((y - y0) * 0.55 + u * 0.021 + seed * 2);
      if (m > 0.7 ? dither(x, y, (m - 0.7) * 0.9) : false) px(x, y, T[2]);
      else if (m < -0.9 && dither(x, y, (-0.9 - m) * 0.8)) px(x, y, T[0]);
    }
  }
  // bosquecillos: de lejos, copas de tres a cinco píxeles
  for (let i = -Math.ceil(ox / 7); i < (w - ox) / 7; i++) {
    if (Math.sin(i * 0.55 + seed) + Math.sin(i * 0.23 + seed * 3) < woods) continue;
    for (let k = 0; k < 2; k++) {
      const x = ox + i * 7 + Math.floor(grain(i, k, seed) * 7), y = top(Math.min(w - 1, Math.max(0, x))) + Math.floor(grain(i, k, seed + 1) * 5);
      const s = 1 + Math.floor(grain(i, k, seed + 2) * 2.4);
      disc(x, y - s, s, wood[1]); r(x, y - 2 * s, s + 1, Math.max(1, s), wood[2]); px(x + Math.max(0, s - 1), y - 2 * s, wood[3]); r(x - s, y - 1, s, 1, wood[0]); px(x, y + 1, wood[0]);
    }
  }
}

/** Mata baja con alguna flor. */
export function bush(x: number, g: number, rad: number, T: Tones, seed: number, flower?: string) {
  leaves(x - rad, g - rad + 1, rad - 1, T, seed);
  leaves(x + rad, g - rad + 1, rad - 1, T, seed + 1);
  leaves(x, g - rad, rad, T, seed + 2);
  r(x - rad * 2, g - 1, rad * 4, 1, T[0]);
  if (flower) for (let i = 0; i < rad * 2; i++) px(x - rad * 1.6 + grain(seed, i, 4) * rad * 3.2, g - 2 - grain(seed, i, 6) * rad * 1.3, flower);
}
