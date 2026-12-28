// Proyección ortográfica común al portátil de la portada y a las láminas de los apuntes.
// Cada cara plana se dibuja una vez en 2D y se coloca con una matriz afín: al girar o
// separar piezas solo cambian las matrices.
// Mundo: x a la derecha, y hacia el fondo, z hacia arriba.

export type V3 = [number, number, number];
export type Pt = [number, number];
export interface View {
  /** ángulos en grados y escala */
  yaw: number;
  pitch: number;
  s: number;
  /** punto del mundo que queda en el centro */
  fx: number;
  fy: number;
  fz: number;
}
export type Matrix = (plane: string, n?: number) => string;

const RAD = Math.PI / 180;
export const clamp = (v: number, a: number, b: number) => Math.min(b, Math.max(a, v));
export const lerp = (a: number, b: number, t: number) => a + (b - a) * t;

export function projector(p: View, w: number, h: number) {
  const ca = Math.cos(p.yaw * RAD), sa = Math.sin(p.yaw * RAD);
  const cp = Math.cos(p.pitch * RAD), sp = Math.sin(p.pitch * RAD);
  const dir = ([x, y, z]: V3): Pt => [p.s * (x * ca + y * sa), -p.s * (z * cp + (-x * sa + y * ca) * sp)];
  const f = dir([p.fx, p.fy, p.fz]);
  return (q: V3): Pt => {
    const [x, y] = dir(q);
    return [x - f[0] + w / 2, y - f[1] + h / 2];
  };
}

/** Matriz SVG de una cara a partir de su función (u, v) → pantalla. */
export function matrixOf(at: (u: number, v: number) => Pt) {
  const o = at(0, 0), u = at(1, 0), v = at(0, 1);
  return `matrix(${[u[0] - o[0], u[1] - o[1], v[0] - o[0], v[1] - o[1], o[0], o[1]].map((k) => k.toFixed(4)).join(" ")})`;
}

/** Rectángulo redondeado como trazado. */
export const rr = (x: number, y: number, w: number, h: number, r = 3) =>
  `M${x + r} ${y}h${w - 2 * r}a${r} ${r} 0 0 1 ${r} ${r}v${h - 2 * r}a${r} ${r} 0 0 1 ${-r} ${r}h${-(w - 2 * r)}a${r} ${r} 0 0 1 ${-r} ${-r}v${-(h - 2 * r)}a${r} ${r} 0 0 1 ${r} ${-r}z`;

/** Color de un subpíxel (k: 0 rojo, 1 verde, 2 azul) con un poco de los otros canales. */
export const subpixel = (v: number, k: number, wash = 0.41) =>
  `rgb(${[0, 1, 2].map((q) => Math.round(q === k ? v : v * wash)).join(" ")})`;

// ---- Láminas ----
// `up`: cara vertical mirando al frente. `flat`: cara horizontal. En las dos, v crece
// hacia abajo en el dibujo. `closed` y `open` son la distancia a lo largo de la normal;
// `at` y `to`, el origen de la cara cerrada y abierta (si falta `to`, no se mueve).
export interface Scene {
  w: number;
  h: number;
  planes: Record<string, { face: "up" | "flat"; closed: number; open: number; at?: V3; to?: V3 }>;
  closed: View;
  open: View;
  /** límites de giro */
  yaw: [number, number];
  pitch: [number, number];
}

export function sceneCamera(sc: Scene, t: number, turn = { yaw: 0, pitch: 0 }) {
  const view = Object.fromEntries((Object.keys(sc.open) as (keyof View)[]).map((k) => [k, lerp(sc.closed[k], sc.open[k], t)])) as unknown as View;
  view.yaw = clamp(view.yaw + turn.yaw, ...sc.yaw);
  view.pitch = clamp(view.pitch + turn.pitch, ...sc.pitch);
  const at = projector(view, sc.w, sc.h);
  const point = (name: string, u: number, v: number, n = 0): Pt => {
    const p = sc.planes[name];
    const d = lerp(p.closed, p.open, t) + n;
    const a = p.at ?? [0, 0, 0], b = p.to ?? a;
    const o = a.map((k, i) => lerp(k, b[i], t));
    return at(p.face === "up" ? [o[0] + u, o[1] - d, o[2] - v] : [o[0] + u, o[1] - v, o[2] + d]);
  };
  return { point, matrix: (name: string, n = 0) => matrixOf((u, v) => point(name, u, v, n)) };
}
