// Habitaciones generadas: el mueble principal sale del tipo de proyecto; las cajas llevan su
// tecnología, y el inquilino, el cuadro y los detalles se sortean con el slug como semilla.
import { GREY, ORANGE } from "../room/render";
import { cat, disc, ease, glow, lamp, line, P, penguin, px, r, raccoon, rng, robot, shadow, table, text, textW, type Ctx } from "./kit";
import { FLOOR as G } from "./plan";
import type { Kind, Room } from "./stock";

type Rand = () => number;
type Prop = (t: number, still: boolean, rand: Rand) => void;
const pick = <T>(rand: Rand, xs: T[]) => xs[(rand() * xs.length) | 0];
const HUES = [P.teal, P.red, P.blue, P.yellow, P.pink, P.green];

function monitor(x: number, y: number, w: number, h: number, screen: string) {
  r(x, y, w, h, P.ink); r(x + 1, y + 1, w - 2, h - 2, P.ink2); r(x + 2, y + 2, w - 4, h - 4, screen);
  r(x + w / 2 - 4, y + h, 8, 5, P.ink2); r(x + w / 2 - 10, y + h + 5, 20, 2, P.ink);
}

/** Tramo de brazo: se estrecha de `w0` a `w1`, con contorno, canto iluminado y canto en sombra. */
function limb(x0: number, y0: number, x1: number, y1: number, w0: number, w1: number, [dark, mid, lit]: string[]) {
  const dx = x1 - x0, dy = y1 - y0, n = Math.hypot(dx, dy), up = dx > 0 ? 1 : -1; // el lado de arriba, sea cual sea el sentido
  for (let y = Math.floor(Math.min(y0, y1) - w0); y <= Math.max(y0, y1) + w0; y++)
    for (let x = Math.floor(Math.min(x0, x1) - w0); x <= Math.max(x0, x1) + w0; x++) {
      const u = ((x - x0) * dx + (y - y0) * dy) / n, v = (((x - x0) * dy - (y - y0) * dx) / n) * -up, half = (w0 + ((w1 - w0) * u) / n) / 2;
      if (u < 0 || u > n || Math.abs(v) > half + 1) continue;
      px(x, y, Math.abs(v) > half ? P.ink : v < -half + 1.3 ? lit : v > half - 1.6 ? dark : mid);
    }
}
function joint(x: number, y: number, rad: number) {
  disc(x, y, rad, P.ink); disc(x, y, rad - 1, P.greyDark); if (rad > 3) disc(x, y - 1, rad - 2, P.grey);
  r(x - 1, y - rad + 1, 2, 1, "#c9c6d2"); px(x, y, P.ink);
}

// Todos ocupan x de 200 a 276
const PROPS: Record<Kind, Prop> = {
  // ordenador y móvil con la misma app
  app(t, still, rand) {
    shadow(200, 72); table(200, 74, 78);
    monitor(202, 30, 48, 41, "#fbf6ea");
    const a = pick(rand, HUES), b = pick(rand, HUES), on = still ? 1 : Math.floor(t / 1400) % 4;
    r(204, 32, 9, 37, a);
    for (let i = 0; i < 4; i++) {
      r(206, 35 + i * 6, 5, 2, i === on ? P.paper : "rgba(255,255,255,.4)");
      r(216, 34 + i * 9, 30, 7, i === on ? b : "#e9dfca"); r(218, 36 + i * 9, 8 + rand() * 14, 1, P.ink2); r(218, 38 + i * 9, 6 + rand() * 10, 1, P.grey);
    }
    r(256, 50, 16, 28, P.ink); r(257, 52, 14, 23, "#fbf6ea"); r(257, 52, 14, 4, a);
    for (let i = 0; i < 4; i++) r(259, 58 + i * 4, 10, 3, i === on ? b : "#e9dfca");
  },
  // navegador con una página que se desplaza
  web(t, still, rand) {
    shadow(200, 72); table(200, 74, 78);
    monitor(204, 20, 66, 51, "#fbf6ea");
    const a = pick(rand, HUES), b = pick(rand, HUES), off = still ? 0 : Math.round(10 * (ease(t % 9000, 1500, 3200) - ease(t % 9000, 6000, 7600)));
    const row = (y: number, h: number, x: number, w: number, col: string) => {
      const y0 = Math.max(29, y - off), y1 = Math.min(69, y - off + h);
      if (y1 > y0) r(x, y0, w, y1 - y0, col);
    };
    row(29, 16, 206, 62, a); row(33, 3, 210, 26, P.paper); row(38, 1, 210, 18, P.paper); row(32, 10, 250, 12, b);
    for (let i = 0; i < 3; i++) { row(48, 12, 208 + i * 20, 17, "#e2d8c3"); row(49, 6, 209 + i * 20, 15, HUES[(i * 2 + (a.length ^ i)) % HUES.length]); row(57, 1, 209 + i * 20, 10, P.greyDark); }
    for (let i = 0; i < 4; i++) row(64 + i * 4, 1, 210, 48 - i * 7, P.grey);
    r(206, 22, 62, 7, "#d8ccb4"); [P.red, P.yellow, P.green].forEach((c, i) => r(208 + i * 4, 24, 2, 2, c)); r(222, 24, 42, 3, P.paper);
  },
  // máquina recreativa
  game(t, still, rand) {
    const a = pick(rand, [P.red, P.blue, P.teal, P.pink]);
    shadow(222, 44);
    r(222, 16, 42, G - 16, P.ink); r(223, 17, 40, G - 18, a); r(223, 17, 3, G - 18, "rgba(255,255,255,.25)"); r(259, 17, 4, G - 18, "rgba(0,0,0,.25)");
    r(226, 19, 34, 9, P.lampLight); text(228, 21, "PLAY", P.redDark); text(247, 21, "1UP", P.redDark);
    r(227, 31, 32, 34, P.ink);
    const T = still ? 700 : t / 28, tri = (v: number, m: number) => Math.abs((v % (2 * m)) - m);
    const bx = 229 + tri(T, 26), by = 33 + tri(T * 0.83 + 9, 28);
    for (let j = 0; j < 3; j++) for (let i = 0; i < 7; i++) if ((i * 5 + j * 3) % 7 !== 2) r(229 + i * 4, 34 + j * 3, 3, 2, HUES[j]);
    r(bx, Math.max(44, by), 2, 2, P.paper); r(Math.min(250, Math.max(228, bx - 3)), 62, 8, 1, P.lampLight);
    r(221, 68, 44, 8, P.ink2); r(221, 68, 44, 1, P.grey); r(230, 63, 1, 6, P.grey); r(229, 61, 3, 3, P.red);
    [P.yellow, P.teal, P.pink].forEach((c, i) => r(242 + i * 6, 70, 3, 2, c));
    r(236, 84, 14, 10, P.ink2); r(239, 87, 2, 4, P.yellow); r(245, 87, 2, 4, P.yellow);
    r(204, G - 14, 13, 3, a); r(206, G - 11, 2, 11, P.grey); r(213, G - 11, 2, 11, P.grey); shadow(204, 13);
  },
  // una red que se va encendiendo capa a capa
  ai(t, still, rand) {
    r(198, 14, 76, 62, P.woodDark); r(200, 16, 72, 58, "#1f3a34"); r(200, 16, 72, 1, "#2f5148");
    const layers = [3, 4, 4, 2], T = still ? 3.4 : (t / 520) % 6, at = (l: number, i: number) => [210 + l * 17, 45 + (i - (layers[l] - 1) / 2) * 13] as const;
    for (let l = 0; l < 3; l++)
      for (let i = 0; i < layers[l]; i++) for (let j = 0; j < layers[l + 1]; j++) {
        const [x0, y0] = at(l, i), [x1, y1] = at(l + 1, j), on = rand() > 0.55 && T > l + 0.5 && T < l + 1.9;
        line(x0, y0, x1, y1, on ? "#e2b04a" : "#355a50");
      }
    layers.forEach((n, l) => { for (let i = 0; i < n; i++) { const [x, y] = at(l, i), on = rand() > 0.35 && T > l && T < l + 2; disc(x, y, 3, P.cream); disc(x, y, 2, on ? P.lamp : "#1f3a34"); } });
    shadow(206, 60); table(206, 62, 84);
    for (let i = 0; i < 3; i++) { r(212 + i * 15, 80 - i * 2, 12, 4 + i * 2, HUES[(rand() * 6) | 0]); r(212 + i * 15, 80 - i * 2, 12, 1, P.paper); }
  },
  // taquillas cerradas y un candado enorme
  security(t, still, rand) {
    const open = still ? -1 : Math.floor(t / 2600) % 9;
    for (let c = 0; c < 3; c++) for (let j = 0; j < 3; j++) {
      const x = 200 + c * 14, y = 20 + j * 28;
      r(x, y, 14, 28, "#46545c"); r(x + 1, y + 1, 12, 26, "#7d8f97"); r(x + 1, y + 1, 12, 1, "#a9babf");
      for (let i = 0; i < 3; i++) r(x + 4, y + 5 + i * 2, 6, 1, "#46545c");
      r(x + 9, y + 15, 2, 4, open === c * 3 + j ? "#62d68b" : P.red);
    }
    shadow(200, 76);
    r(248, 56, 4, 16, P.grey); r(266, 56, 4, 16, P.grey); r(250, 52, 18, 4, P.grey); r(250, 52, 18, 1, "#c9c6d2");
    r(244, 70, 30, 34, "#8a6a2c"); r(245, 71, 28, 32, "#d8a94a"); r(245, 71, 28, 1, "#f0c869"); r(245, 71, 1, 32, "#f0c869");
    disc(259, 83, 3, P.ink); r(258, 85, 3, 9, P.ink);
    if (rand() > 0.5) for (let i = 0; i < 4; i++) { px(248, 75 + i * 7, "#8a6a2c"); px(270, 75 + i * 7, "#8a6a2c"); }
  },
  // dos armarios de servidores
  system(t, still, rand) {
    shadow(202, 72);
    for (let k = 0; k < 2; k++) {
      const x = 202 + k * 37;
      r(x, 18, 34, G - 18, P.ink); r(x + 1, 19, 32, G - 21, "#343b52"); r(x + 1, 19, 32, 1, "#5c6688");
      for (let i = 0; i < 9; i++) {
        const y = 22 + i * 9, kind = (rand() * 3) | 0;
        r(x + 3, y, 28, 7, "#1d2233"); r(x + 3, y, 28, 1, "#4a5372");
        if (kind === 0) for (let q = 0; q < 6; q++) r(x + 5 + q * 3, y + 2, 2, 4, "#3a4260");
        if (kind === 1) for (let q = 0; q < 3; q++) r(x + 5, y + 2 + q * 2, 15, 1, "#3a4260");
        if (kind === 2) { r(x + 5, y + 2, 14, 4, "#16382f"); r(x + 6, y + 3, 3 + ((still ? 5 : Math.floor(t / 300) + i * 3) % 9), 1, "#62d68b"); }
        const blink = still || Math.floor(t / (170 + rand() * 500)) % 3;
        px(x + 25, y + 3, blink ? "#62d68b" : "#24402f"); px(x + 28, y + 3, rand() > 0.8 ? P.lamp : "#5b7fd1");
      }
    }
    for (let i = 0; i < 3; i++) { const c = HUES[(rand() * 6) | 0]; line(212 + i * 6, 17, 214 + i * 6, 6 + i * 2, c); line(214 + i * 6, 6 + i * 2, 252 + i * 6, 6 + i * 2, c); line(252 + i * 6, 6 + i * 2, 254 + i * 6, 17, c); }
  },
  // brazo articulado que pasa piezas de la cinta a la caja
  robot(t, still, rand) {
    shadow(200, 74);
    // panel de herramientas
    r(203, 14, 46, 21, "#262036"); r(203, 14, 46, 1, "#4b4358"); r(203, 34, 46, 1, P.ink);
    for (let y = 17; y < 34; y += 3) for (let x = 205; x < 248; x += 3) px(x, y, P.ink);
    const grip = pick(rand, [P.red, P.teal, P.yellow]), S = P.grey, L = "#c9c6d2", D = P.greyDark;
    r(207, 17, 3, 7, grip); r(207, 17, 1, 7, "rgba(255,255,255,.35)"); r(208, 24, 1, 7, L); // destornillador
    r(214, 17, 5, 2, S); r(214, 17, 1, 4, L); r(218, 17, 1, 4, S); r(215, 20, 3, 1, S); r(216, 21, 1, 9, L); r(217, 21, 1, 9, D); r(215, 29, 3, 2, S); // llave fija
    r(223, 17, 2, 5, L); r(226, 17, 2, 5, S); r(224, 21, 3, 2, D); for (let i = 0; i < 8; i++) { px(223 - (i > 3 ? 1 : 0), 23 + i, grip); px(224 - (i > 3 ? 1 : 0), 23 + i, grip); px(226 + (i > 3 ? 1 : 0), 23 + i, grip); px(227 + (i > 3 ? 1 : 0), 23 + i, grip); } // alicates
    r(232, 17, 8, 3, S); r(232, 17, 8, 1, L); r(232, 20, 1, 1, D); r(235, 20, 2, 11, P.wood); r(236, 20, 1, 11, P.woodDark); // martillo
    disc(244, 21, 3, P.lamp); disc(244, 21, 1, "#262036"); // cinta aislante

    table(200, 76, 80);
    const T = still ? 2500 : t % 7000, lap = still ? 0 : Math.floor(t / 7000), color = (k: number) => HUES[(lap + k) % 6];
    const down = Math.max(ease(T, 700, 1200) - ease(T, 1500, 2000), ease(T, 3300, 3700) - ease(T, 4000, 4400));
    const go = ease(T, 2000, 3300) - ease(T, 4500, 6000), shut = T > 1300 && T < 3850;
    const wx = 211 + 24 * go, wy = 50 + 6 * down;

    // cinta: trae la pieza siguiente mientras el brazo vuelve
    r(201, 73, 21, 7, P.ink); r(202, 74, 19, 2, D); r(202, 74, 19, 1, S);
    const roll = still ? 0 : T > 4600 && T < 6400 ? Math.floor(t / 110) % 4 : 0;
    for (let x = 202 + roll; x < 221; x += 4) px(x, 75, P.ink2);
    for (const x of [204, 211, 218]) { disc(x, 78, 1, S); px(x, 78, P.ink); }
    // caja con las ya clasificadas
    const cube = (x: number, y: number, c: string) => { r(x, y, 7, 7, P.ink); r(x + 1, y + 1, 5, 5, c); r(x + 1, y + 1, 5, 1, "rgba(255,255,255,.45)"); r(x + 1, y + 5, 5, 1, "rgba(0,0,0,.25)"); };
    cube(228, 73, color(4)); cube(235, 73, color(5));
    if (T >= 3850) cube(232, 66, color(0));
    r(225, 76, 20, 4, P.ink); r(226, 77, 18, 2, P.blueDark); r(226, 77, 18, 1, P.blue);
    if (T < 1350) cube(208, 67, color(0)); else if (T > 4600) cube(201 + 7 * ease(T, 4600, 6400), 67, color(1));

    // hombro, codo y muñeca: dos huesos de largo fijo, con el codo siempre arriba
    const [sx, sy, A, B] = [261, 62, 27, 31], qx = wx - sx, qy = wy - sy, q = Math.hypot(qx, qy);
    const a = Math.atan2(qy, qx) + Math.acos(Math.min(1, (A * A + q * q - B * B) / (2 * A * q)));
    const ex = sx + Math.cos(a) * A, ey = sy + Math.sin(a) * A;
    const paint = pick(rand, [["#b5601f", "#f09a3e", "#ffc67c"], ["#a07a22", "#e8c15a", "#f8e6a8"], ["#2a7069", "#4fb3a9", "#8fdcd2"]]);
    // peana giratoria
    r(249, 76, 25, 4, P.ink); r(250, 76, 23, 3, D); r(250, 76, 23, 1, S); for (const x of [252, 270]) px(x, 78, L);
    r(253, 70, 17, 6, P.ink); r(254, 71, 15, 5, paint[1]); r(254, 71, 15, 1, paint[2]); r(265, 72, 4, 4, paint[0]); r(255, 73, 5, 2, P.ink2); px(256, 73, still || Math.floor(t / 400) % 2 ? "#62d68b" : "#24402f"); px(258, 73, P.red);
    r(255, 60, 13, 10, P.ink); r(256, 61, 11, 9, D); r(256, 61, 2, 9, S);
    // manguera por detrás del brazo
    for (let i = 0; i <= 24; i++) { const u = i / 24; r(268 + (ex + 3 - 268) * u + Math.sin(u * Math.PI) * 5, 70 + (ey - 1 - 70) * u, 2, 2, P.ink); }
    limb(sx, sy, ex, ey, 8, 6, paint);
    joint(sx, sy, 5);
    limb(ex, ey, wx, wy, 6, 4, paint);
    joint(ex, ey, 4);
    // muñeca y pinza, siempre a plomo
    if (shut) cube(wx - 3, wy + 11, color(0));
    r(wx - 2, wy, 5, 6, P.ink); r(wx - 1, wy, 3, 5, S); r(wx - 1, wy, 1, 5, L);
    r(wx - 5, wy + 5, 11, 4, P.ink); r(wx - 4, wy + 6, 9, 2, D); r(wx - 4, wy + 6, 9, 1, S);
    const gap = shut ? 4 : 6;
    for (const d of [-1, 1]) { const x = wx + d * gap; r(x - 1, wy + 8, 3, 7, P.ink); r(x, wy + 8, 1, 6, L); }
    joint(wx, wy, 3);
  },
  // sin pistas: el plano en la pared y la mesa de trabajo
  workshop(t, still, rand) {
    shadow(200, 74); table(200, 76, 78);
    r(204, 18, 66, 42, "#2f4f86"); r(205, 19, 64, 40, "#3b61a3");
    for (let x = 211; x < 268; x += 8) r(x, 19, 1, 40, "#4a72b8");
    for (let y = 25; y < 58; y += 8) r(205, y, 64, 1, "#4a72b8");
    const w = 14 + ((rand() * 14) | 0), h = 12 + ((rand() * 12) | 0), done = still ? 1 : ease(t % 8000, 500, 3500);
    r(214, 28, w * done, 1, "#cfe0ff"); r(214, 28, 1, h * done, "#cfe0ff"); r(214 + w - w * done, 28 + h, w * done, 1, "#cfe0ff"); r(214 + w, 28 + h - h * done, 1, h * done, "#cfe0ff");
    disc(256, 40, 5, "#cfe0ff"); disc(256, 40, 4, "#3b61a3"); line(214 + w, 40, 250, 40, "#cfe0ff");
    r(210, 68, 16, 10, P.red); r(210, 68, 16, 1, "#f18b60"); r(215, 65, 6, 3, P.ink2);
    line(236, 76, 250, 72, P.grey, 2); r(250, 69, 6, 6, P.greyDark);
  },
};

// ---------- portadas de los proyectos, colgadas en la pared ----------
const art = new Map<string, HTMLImageElement>();
/** Avisa cuando una portada termina de cargar, por si la planta está quieta. */
export const onArt = { ready: () => {} };
function coverOf(src: string) {
  let img = art.get(src);
  if (!img) {
    art.set(src, (img = new Image()));
    img.onload = () => onArt.ready();
    img.src = src;
  }
  return img.complete && img.naturalWidth ? img : null;
}

function wallPiece(c: Ctx, room: Room, rand: Rand, t: number, still: boolean) {
  const x = 144, y = 14, k = room.piece;
  if (room.cover) {
    r(x, y, 36, 36, P.woodDark); r(x + 1, y + 1, 34, 1, P.woodLight); r(x + 2, y + 2, 32, 32, P.paper);
    const img = coverOf(room.cover);
    if (img) {
      const q = Math.min(28 / img.naturalWidth, 28 / img.naturalHeight), w = Math.round(img.naturalWidth * q), h = Math.round(img.naturalHeight * q);
      c.save(); c.imageSmoothingEnabled = true; c.imageSmoothingQuality = "high";
      c.drawImage(img, x + 4 + ((28 - w) >> 1), y + 4 + ((28 - h) >> 1), w, h);
      c.restore();
    }
  } else if (k === 0) {
    // corcho con notas
    r(x, y, 42, 30, P.woodDark); r(x + 1, y + 1, 40, 28, "#b98a58");
    for (let i = 0; i < 5; i++) { const nx = x + 3 + (i % 3) * 13, ny = y + 3 + ((i / 3) | 0) * 13; r(nx, ny, 10, 10, pick(rand, [P.paper, "#f4d77d", "#bfe0d8", "#f2c1cc"])); r(nx + 2, ny + 4, 6, 1, P.greyDark); r(nx + 2, ny + 6, 4, 1, P.greyDark); px(nx + 5, ny, P.red); }
  } else if (k === 1) {
    // reloj
    const cx = x + 18, cy = y + 15, a = still ? 0.9 : t / 9000;
    disc(cx, cy, 13, P.ink); disc(cx, cy, 12, P.paper);
    for (let i = 0; i < 12; i++) px(cx + Math.round(Math.sin((i * Math.PI) / 6) * 10), cy - Math.round(Math.cos((i * Math.PI) / 6) * 10), P.ink2);
    line(cx, cy, cx + Math.sin(a) * 8, cy - Math.cos(a) * 8, P.ink2); line(cx, cy, cx + Math.sin(a / 12 + 2) * 5, cy - Math.cos(a / 12 + 2) * 5, P.red); px(cx, cy, P.ink);
  } else {
    // estante con maceta y libros
    r(x, y + 24, 42, 2, P.wood); r(x, y + 24, 42, 1, P.woodLight); r(x + 4, y + 26, 2, 4, P.woodDark); r(x + 36, y + 26, 2, 4, P.woodDark);
    r(x + 5, y + 17, 8, 7, P.red); r(x + 4, y + 16, 10, 2, "#f18b60");
    for (const [dx, h] of [[-3, 7], [0, 11], [3, 8]]) { line(x + 9, y + 15, x + 9 + dx, y + 16 - h, P.green); disc(x + 9 + dx, y + 15 - h, 1, P.green); }
    for (let i = 0, bx = x + 19; i < 4; i++) { const w = 3 + ((rand() * 3) | 0), h = 10 + ((rand() * 6) | 0); r(bx, y + 24 - h, w, h, pick(rand, HUES)); r(bx, y + 24 - h, 1, h, "rgba(255,255,255,.25)"); bx += w; }
  }
}

/** Cajas apiladas con la tecnología del proyecto, de más a menos importante. */
function crates(labels: string[], rand: Rand) {
  let y = G;
  const n = labels.length;
  [...labels].reverse().forEach((s, i) => {
    const w = Math.max(24, textW(s) + 9), x = 142 + ((rand() * 3) | 0) + (i === n - 1 ? 1 : 0);
    if (!i) shadow(x, w);
    y -= 13;
    r(x, y, w, 13, P.woodDark); r(x, y, w, 1, P.woodLight); r(x + 1, y + 2, w - 2, 9, i % 2 ? "#a97c4b" : "#b98a58"); r(x + 1, y + 6, w - 2, 1, "#97703f");
    r(x + 3, y + 3, textW(s) + 3, 7, P.paper); text(x + 5, y + 4, s, P.ink2);
  });
}

function tenant(who: number, rand: Rand, t: number, still: boolean) {
  const col = pick(rand, [P.teal, P.yellow, P.pink, P.blue]);
  if (who === 4) return cat(196, G - 9, rand() > 0.5 ? ORANGE : GREY, still ? 0 : t, false);
  // pasea entre las cajas y el mueble, con una parada en cada lado
  const T = still ? 3200 : t % 12000, go = ease(T, 500, 3000), back = ease(T, 7000, 9500);
  const x = 192 + 42 * (go - back), walk = !still && ((T > 500 && T < 3000) || (T > 7000 && T < 9500)), left = T > 7000 && T < 9500;
  const step = walk ? Math.floor(t / 150) % 2 : 0;
  shadow(x + 1, who === 1 ? 15 : 12);
  if (who === 0) penguin(x, G - 18, step, null, left);
  else if (who === 1) raccoon(x, G, step, left);
  else robot(x, G - 13, who === 2 ? col : P.cream, step);
}

export function drawRoom(c: Ctx, room: Room, t: number, still: boolean) {
  // cada parte con su sorteo: así un cambio en una no altera las demás
  const rand = (k: number) => { const f = rng(room.seed + k * 7919); f(); return f; };
  wallPiece(c, room, rand(1), t, still);
  crates(room.labels, rand(2));
  PROPS[room.kind](t, still, rand(3));
  tenant(room.tenant, rand(4), t, still);
  lamp(192, 4, true);
  glow(192, 13, G - 12, 50);
}
