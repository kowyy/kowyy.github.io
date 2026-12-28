// Dibuja la habitación en un canvas de 320 × 180.
// Todo lo que hay aquí es un "placeholder" procedural: si existe un sprite en
// public/sprites/ (ver public/sprites/README.md) se dibuja ese en su lugar.

import { W, H, deskDepth, hotspots, cats, type Hotspot } from "./scene";

export const P = {
  ink: "#1a1626", ink2: "#262036",
  wall: "#91cace", wallDark: "#74afb6", wallLight: "#a5d7d9", trim: "#c7a46a",
  floor: "#d8b87e", floorDark: "#c2a067", floorLight: "#e6c994",
  wood: "#d9b67a", woodDark: "#b8935a", woodLight: "#ecd29e",
  cream: "#efe3c8", paper: "#f6efdc", lamp: "#ffb35c", lampLight: "#ffd99a",
  teal: "#4fb3a9", tealDark: "#2f7f78", red: "#d25a4c", redDark: "#9c3b33",
  blue: "#5b7fd1", blueDark: "#3d5a9e", yellow: "#e8c15a", green: "#6aa84f", greenDark: "#3f7a3a",
  pink: "#e08aa8", grey: "#8c8aa0", greyDark: "#5d5a72",
  skin: "#f0c39b", skinDark: "#d39b76", mouth: "#c47e62",
  hair: "#e8c56a", hairDark: "#b88f3a", hairLight: "#f8e6a8", eye: "#4f9be8",
  sweater: "#26252c", sweaterDark: "#18171d", sweaterLight: "#3a3944",
  jeans: "#2e4a7a", jeansDark: "#223860", jeansLight: "#40609a", black: "#111018",
  hoodie: "#3f6fb0", // lomo de libro en la estantería
};

export type Phase = "day" | "dusk" | "night";

export function phaseFor(hour: number): Phase {
  if (hour >= 8 && hour < 18) return "day";
  if ((hour >= 18 && hour < 21) || (hour >= 6 && hour < 8)) return "dusk";
  return "night";
}

export type State = {
  t: number; // ms
  hour: number;
  minute: number;
  phase: Phase;
  rainy: boolean;
  hover: string | null;
  cat: { orange: CatAnim; grey: CatAnim };
  sprites: Record<string, HTMLImageElement>;
  reduced: boolean;
};

// Generador pseudoaleatorio con semilla: la escena es la misma en cada visita.
function rng(seed: number) {
  return () => {
    seed = (seed * 1664525 + 1013904223) >>> 0;
    return seed / 2 ** 32;
  };
}

let c: CanvasRenderingContext2D;
const r = (x: number, y: number, w: number, h: number, col: string) => {
  c.fillStyle = col;
  c.fillRect(x | 0, y | 0, w | 0, h | 0);
};
const px = (x: number, y: number, col: string) => r(x, y, 1, 1, col);

// ---------- fondo ----------

function wall() {
  r(0, 0, W, 128, P.wall);
  // papel pintado de rayas suaves
  for (let x = 0; x < W; x += 16) r(x, 0, 8, 124, P.wallLight);
  r(0, 0, W, 4, P.trim);
  r(0, 122, W, 6, P.trim);
  r(0, 121, W, 1, P.wallDark);
}

function floor() {
  r(0, 128, W, 52, P.floor);
  for (let y = 128; y < H; y += 8) {
    r(0, y, W, 1, P.floorDark);
    const off = ((y - 128) / 8) % 2 ? 0 : 24;
    for (let x = off; x < W; x += 48) r(x, y, 1, 8, P.floorDark);
  }
  for (let y = 130; y < H; y += 8) r(0, y, W, 1, P.floorLight);
}

// Paleta del paisaje según la hora (y si llueve).
function landscape(s: State) {
  if (s.phase === "night")
    return { far: "#2a2758", farShade: "#221f4a", snow: "#6a6ca6", snowShade: "#55578c", mid: "#1c1940", pine: "#12102a", pineLit: "#1a1738", haze: "rgba(60,60,120,0.25)" };
  if (s.phase === "dusk")
    return { far: "#8a5f8f", farShade: "#6e4b7a", snow: "#ffd0b8", snowShade: "#d9a2a4", mid: "#57406f", pine: "#2f2549", pineLit: "#3e305c", haze: "rgba(255,170,140,0.22)" };
  if (s.rainy)
    return { far: "#8a93a8", farShade: "#77809a", snow: "#dfe4ee", snowShade: "#c3c9d8", mid: "#62766d", pine: "#3c5048", pineLit: "#4b6157", haze: "rgba(210,218,232,0.45)" };
  return { far: "#8ea6d4", farShade: "#7189c0", snow: "#f4f8ff", snowShade: "#c9d6f0", mid: "#5d9474", pine: "#2f6a4c", pineLit: "#3f8460", haze: "rgba(230,240,255,0.25)" };
}

function sky(s: State) {
  const x0 = 26, y0 = 24, w = 60, h = 52;
  const g = c.createLinearGradient(0, y0, 0, y0 + h);
  if (s.phase === "day") {
    g.addColorStop(0, s.rainy ? "#7d8aa6" : "#6fb6ff");
    g.addColorStop(1, s.rainy ? "#a7b0c2" : "#cfeaff");
  } else if (s.phase === "dusk") {
    g.addColorStop(0, "#4b3f8f");
    g.addColorStop(0.55, "#e07a6a");
    g.addColorStop(1, "#ffc27a");
  } else {
    g.addColorStop(0, "#0d0b22");
    g.addColorStop(1, "#2b2560");
  }
  c.fillStyle = g;
  c.fillRect(x0, y0, w, h);

  c.save();
  c.beginPath();
  c.rect(x0, y0, w, h);
  c.clip();

  const L = landscape(s);
  const rand = rng(7);
  // estrellas
  if (s.phase !== "day") {
    for (let i = 0; i < 30; i++) {
      const sx = x0 + ((rand() * w) | 0), sy = y0 + ((rand() * h * 0.45) | 0);
      const tw = Math.sin(s.t / 600 + i * 1.7) > 0.6 ? P.lampLight : "#cfd3ff";
      if (s.phase === "night" || i % 4 === 0) px(sx, sy, tw);
    }
    // estrella fugaz de vez en cuando
    if (s.phase === "night" && !s.rainy && !s.reduced) {
      const k = (s.t % 11000) / 700;
      if (k < 1) {
        const sx = x0 + 50 - k * 30, sy = y0 + 4 + k * 10;
        for (let i = 0; i < 5; i++) px(sx + i * 1.5, sy - i * 0.5, `rgba(255,250,220,${1 - i / 5})`);
      }
    }
  }
  // sol / luna
  if (!s.rainy) {
    if (s.phase === "day") {
      r(x0 + 19, y0 + 2, 8, 8, "#fff2a8");
      r(x0 + 18, y0 + 3, 10, 6, "#fff2a8");
    } else if (s.phase === "dusk") {
      // sol poniéndose detrás de las montañas
      r(x0 + 35, y0 + 9, 10, 10, "#ffe08a");
      r(x0 + 34, y0 + 10, 12, 8, "#ffe08a");
      r(x0 + 36, y0 + 8, 8, 1, "#fff2b8");
    } else {
      r(x0 + 19, y0 + 2, 8, 8, "#f4f1d8");
      r(x0 + 18, y0 + 3, 10, 6, "#f4f1d8");
      r(x0 + 22, y0 + 3, 3, 2, "#d6d2b4");
      r(x0 + 20, y0 + 7, 2, 1, "#d6d2b4");
    }
  }
  // nubes que se mueven
  const cloudCol = s.phase === "night" ? "#3a3570" : s.phase === "dusk" ? "#f2a48a" : "#ffffff";
  const n = s.rainy ? 5 : 2;
  for (let i = 0; i < n; i++) {
    const speed = s.reduced ? 0 : s.t / (9000 + i * 4000);
    const cx = x0 - 20 + ((((i * 37 + speed * 10) % (w + 30)) + w + 30) % (w + 30));
    const cy = y0 + 5 + i * 5;
    r(cx, cy, 16, 4, cloudCol);
    r(cx + 3, cy - 2, 9, 3, cloudCol);
    r(cx + 1, cy + 4, 14, 1, s.phase === "day" ? "#dfe9f5" : cloudCol);
  }
  // pájaros (de día)
  if (s.phase === "day" && !s.rainy) {
    for (let i = 0; i < 3; i++) {
      const bx = s.reduced ? x0 + 30 + i * 6 : x0 + w + 10 - ((s.t / 90 + i * 9) % (w + 40));
      const by = y0 + 14 + i * 3 + Math.round(Math.sin(s.t / 500 + i) * 1);
      const up = s.reduced ? 0 : Math.floor(s.t / 180 + i) % 2;
      px(bx, by + up, P.ink2);
      px(bx + 1, by + 1, P.ink2);
      px(bx + 2, by + up, P.ink2);
    }
  }

  // montañas lejanas: cara iluminada a la izquierda, sombra a la derecha y nieve en las cumbres
  const peaks: [number, number][] = [[x0 + 12, y0 + 7], [x0 + 31, y0 + 15], [x0 + 49, y0 + 4], [x0 + 66, y0 + 12]];
  for (let x = x0; x < x0 + w; x++) {
    let top = 999, pk = peaks[0];
    for (const p of peaks) {
      const y = p[1] + Math.abs(x - p[0]) * 0.9;
      if (y < top) (top = y), (pk = p);
    }
    top = Math.round(top);
    const shade = x > pk[0];
    r(x, top, 1, y0 + h - top, shade ? L.farShade : L.far);
    // la nieve baja más en el centro del pico y acaba en dientes
    const depth = pk[1] < y0 + 10 ? 6 : 3;
    const snowBottom = pk[1] + depth + ((x * 7) % 3 === 0 ? 1 : 0) - (Math.abs(x - pk[0]) > depth ? 1 : 0);
    if (top < snowBottom) r(x, top, 1, snowBottom - top, shade ? L.snowShade : L.snow);
  }
  // colinas intermedias, redondeadas
  const hill = (x: number) => Math.round(y0 + 33 + Math.sin((x - x0) * 0.1 + 0.5) * 3 + Math.sin((x - x0) * 0.27 + 1) * 1.2);
  for (let x = x0; x < x0 + w; x++) r(x, hill(x), 1, y0 + h - hill(x), L.mid);
  // cabaña en la colina: humo de día, ventana encendida de noche
  const cbx = x0 + 10, cby = hill(x0 + 12) - 3;
  const wall = s.phase === "day" ? "#7a4a35" : L.pine, roof = s.phase === "day" ? "#a2402f" : L.pine;
  r(cbx, cby, 5, 3, wall);
  r(cbx - 1, cby - 1, 7, 1, roof);
  r(cbx, cby - 2, 5, 1, roof);
  r(cbx + 1, cby - 3, 3, 1, roof);
  px(cbx + 3, cby - 4, roof);
  if (s.phase !== "day") px(cbx + 2, cby + 1, P.lampLight);
  if (!s.reduced && !s.rainy)
    for (let i = 0; i < 4; i++) {
      const k = (s.t / 160 + i * 6) % 24;
      const col = s.phase === "night" ? `rgba(160,160,200,${0.5 - k / 50})` : `rgba(255,255,255,${0.7 - k / 36})`;
      px(cbx + 3 + Math.round(Math.sin(s.t / 700 + i) + k / 8), cby - 5 - k / 3, col);
    }
  // niebla entre las montañas
  r(x0, y0 + 29, w, 2, L.haze);
  if (s.rainy) r(x0, y0 + 31, w, 5, L.haze);

  // bosque de pinos en primer plano
  const pr = rng(23);
  for (let x = x0 - 3; x < x0 + w + 3; ) {
    const th = 9 + ((pr() * 9) | 0);
    const base = y0 + h + 1;
    const lit = pr() > 0.5;
    for (let k = 0; k < th; k++) {
      // tres "pisos" de ramas: el ancho crece y vuelve a encogerse un poco
      const tier = k / th;
      const hw = Math.floor(k * 0.42 - (k % 4 === 0 && k > 3 ? 1 : 0));
      r(x - hw, base - th - 2 + k, hw * 2 + 1, 1, L.pine);
      if (lit && hw > 0 && tier > 0.2) px(x - hw, base - th - 2 + k, L.pineLit);
    }
    r(x, base - 3, 1, 3, s.phase === "day" ? "#3a2a22" : L.pine);
    x += 4 + ((pr() * 4) | 0);
  }
  r(x0, y0 + h - 2, w, 2, L.pine);

  // luciérnagas entre los pinos
  if (s.phase !== "day" && !s.rainy && !s.reduced) {
    const fr = rng(31);
    for (let i = 0; i < 7; i++) {
      const fx = x0 + 3 + fr() * (w - 6) + Math.sin(s.t / 900 + i * 2) * 3;
      const fy = y0 + h - 4 - fr() * 12 + Math.cos(s.t / 1100 + i) * 2;
      const on = Math.sin(s.t / 400 + i * 2.3) > 0.2;
      if (on) px(fx, fy, "#e8f57a");
    }
  }

  // lluvia
  if (s.rainy && !s.reduced) {
    const rr = rng(11);
    for (let i = 0; i < 40; i++) {
      const rx = x0 + rr() * w;
      const ry = y0 + (((rr() * h + s.t / 8) % h) | 0);
      r(rx, ry, 1, 3, "rgba(220,230,255,0.55)");
    }
  }
  c.restore();
}

function windowFrame(s: State) {
  sky(s);
  // Marco retranqueado y cantos iluminados hacia el cristal.
  const edge = "#91653f";
  r(22, 20, 68, 4, P.woodDark);
  r(22, 76, 68, 4, P.woodDark);
  r(22, 20, 4, 60, P.woodDark);
  r(86, 20, 4, 60, P.woodDark);
  r(55, 24, 2, 52, P.woodDark);
  r(26, 49, 60, 2, P.woodDark);
  r(23, 21, 66, 1, P.woodLight);
  r(24, 23, 64, 1, edge);
  r(25, 24, 1, 52, edge);
  r(86, 24, 1, 52, P.woodLight);
  r(26, 24, 60, 2, "rgba(36,28,52,0.14)");
  r(55, 24, 1, 52, P.wood);
  r(26, 49, 60, 1, P.wood);
  r(25, 76, 62, 1, P.woodLight);
  r(24, 79, 64, 1, edge);
  // alféizar
  r(18, 80, 76, 4, P.wood);
  r(18, 80, 76, 1, P.woodLight);
  r(18, 83, 76, 1, edge);
  r(71, 80, 7, 1, P.woodDark);
  // cactus
  r(70, 72, 6, 8, P.redDark);
  r(70, 72, 6, 1, P.red);
  r(71, 73, 1, 6, "#c65c43");
  r(71, 64, 4, 8, P.green);
  r(69, 66, 2, 3, P.green);
  r(75, 67, 2, 3, P.green);
  px(72, 66, P.greenDark);
  px(73, 69, P.greenDark);
  // cortinas
  const sway = s.reduced ? 0 : Math.round(Math.sin(s.t / 1400));
  for (const [x, dir] of [[14, 1], [88, -1]] as const) {
    r(x, 16, 10, 66, P.red);
    for (let i = 0; i < 10; i += 3) r(x + i, 16, 1, 66 + (i % 2 ? sway * dir : 0), P.redDark);
    for (const fold of [1, 4, 7]) r(x + fold, 18, 1, 62, "rgba(255,215,161,0.21)");
    r(x, 80, 10, 2 + Math.max(0, sway * dir), P.red);
  }
  r(10, 14, 92, 3, P.woodDark);
  r(10, 14, 92, 1, P.woodLight);
  r(10, 16, 92, 1, edge);
}

function shelf(s: State, hover: boolean) {
  const x0 = 102, y0 = 36, w = 48, h = 92;
  // Costado en sombra, cornisa y zócalo apoyado sobre las tablas.
  r(x0 + w, y0 + 1, 2, h + 1, "#89613f");
  r(x0, y0, w, h + 2, P.woodDark);
  r(x0, y0, 1, h, P.woodLight);
  r(x0 + 2, y0 + 2, w - 4, h - 4, "#906744");
  r(x0 - 1, y0, w + 4, 1, P.woodLight);
  r(x0 - 1, y0 + 1, w + 4, 1, P.wood);
  r(x0, y0 + h, w, 2, "#91653f");
  r(x0 + 2, y0 + h, w - 4, 1, "#a77a4b");
  const rand = rng(42);
  const cols = [P.red, P.blue, P.teal, P.yellow, P.green, P.pink, P.cream, P.grey, P.hoodie];
  const rows = [y0 + 4, y0 + 26, y0 + 48, y0 + 70];
  rows.forEach((ry, ri) => {
    r(x0 + 2, ri === 0 ? ry - 2 : ry, w - 4, ri === 0 ? 4 : 2, "#714c38");
    r(x0 + 2, ry + 1, 2, 19, "#795439");
    let x = x0 + 3;
    while (x < x0 + w - 6) {
      const bw = 3 + ((rand() * 3) | 0);
      const bh = 12 + ((rand() * 7) | 0);
      if (rand() > 0.88) {
        x += 3;
        continue;
      }
      const col = cols[(rand() * cols.length) | 0];
      // libro inclinado
      if (rand() > 0.9 && x < x0 + w - 12) {
        for (let i = 0; i < bh - 2; i++) r(x + ((i / 3) | 0), ry + 19 - i, bw, 1, col);
        x += bw + 5;
        continue;
      }
      const lift = hover && !s.reduced && (ri * 7 + x) % 5 === 0 ? Math.round(Math.sin(s.t / 160 + x) + 1) : 0;
      r(x, ry + 20 - bh - lift, bw, bh, col);
      r(x + bw - 1, ry + 20 - bh - lift, 1, bh, "rgba(49,26,38,0.22)");
      r(x, ry + 20 - bh - lift, 1, bh, "rgba(255,235,180,0.17)");
      r(x, ry + 22 - bh - lift, bw, 1, "rgba(0,0,0,0.25)");
      r(x, ry + 20 - 4 - lift, bw, 1, "rgba(255,255,255,0.25)");
      x += bw;
    }
    r(x0 + 2, ry + 19, w - 4, 1, "rgba(54,27,34,0.22)");
    r(x0 + 2, ry + 20, w - 4, 2, P.wood);
    r(x0 + 2, ry + 20, w - 4, 1, P.woodLight);
  });
  terrarium(x0 + 4, y0 - 25);
  rowletPlush(x0 + 27, y0 - 14);
}

function rowletPlush(x: number, y: number) {
  const tan = "#e5c49e", shadow = "#c59b75", white = "#faf7f1", orange = "#eb874e";
  // Cuerpo redondeado y barriga blanca.
  r(x + 5, y, 5, 1, tan);
  r(x + 3, y + 1, 9, 1, tan);
  r(x + 2, y + 2, 11, 10, tan);
  r(x + 1, y + 4, 13, 7, tan);
  r(x, y + 7, 15, 5, tan);
  r(x + 1, y + 12, 13, 1, shadow);
  r(x + 3, y + 10, 9, 4, white);
  for (const side of [-1, 1]) {
    const cx = x + 7 + side * 3;
    // Discos faciales y ojos bordados.
    r(cx - 1, y + 2, 3, 6, white);
    r(cx - 2, y + 3, 5, 4, white);
    r(cx - 1, y + 5, 3, 1, P.ink2);
    // Alas apoyadas a los lados y patas por delante de la barriga.
    r(cx + side * 2, y + 10, 1, 2, shadow);
    const foot = cx + side;
    r(foot - 1, y + 11, 3, 3, orange);
    r(foot - 2, y + 12, 5, 1, orange);
    px(foot, y + 11, P.lamp);
    px(foot, y + 13, "#cf6841");
    // Dos hojas a modo de pajarita.
    const leaf = cx - side;
    r(leaf - 1, y + 8, 3, 2, P.teal);
    px(leaf, y + 10, P.tealDark);
  }
  r(x + 7, y + 4, 1, 2, white);
  r(x + 6, y + 6, 3, 1, orange);
  px(x + 7, y + 7, orange);
  px(x + 7, y + 9, P.tealDark);
}

function terrarium(x: number, y: number) {
  // Cilindro de cristal, con el papel de la pared visible a través del fondo.
  const glass = "#e0f3f6", rim = "#799ab0";
  r(x + 1, y + 1, 10, 23, "rgba(224,248,242,0.28)");
  r(x, y + 1, 1, 23, rim);
  r(x + 11, y + 1, 1, 23, rim);
  r(x + 1, y, 10, 1, glass);
  r(x + 2, y + 1, 8, 1, "#9abbcc");
  r(x + 1, y + 24, 10, 1, rim);

  // Grava, tierra y musgo.
  r(x + 1, y + 18, 10, 6, "#674638");
  r(x + 1, y + 20, 10, 1, P.woodLight);
  for (const dx of [2, 5, 6, 9]) px(x + dx, y + 23, "#ab7351");
  r(x + 1, y + 16, 10, 3, P.greenDark);
  r(x + 2, y + 16, 8, 2, P.green);
  r(x + 5, y + 15, 4, 2, "#98bd56");
  px(x + 3, y + 17, P.yellow);

  // Tronco curvado y pequeñas ramas del ficus.
  r(x + 4, y + 13, 3, 3, "#895438");
  r(x + 6, y + 10, 2, 4, "#895438");
  r(x + 4, y + 13, 2, 1, P.woodDark);
  px(x + 3, y + 16, P.woodDark);
  for (const [dx, dy] of [[5, 5], [2, 7], [7, 8], [4, 9], [2, 11], [7, 12]]) {
    r(x + dx, y + dy, 3, 2, "#286348");
    r(x + dx, y + dy - 1, 2, 2, P.greenDark);
    px(x + dx, y + dy - 1, P.green);
  }
  r(x + 1, y + 2, 1, 9, glass);
  r(x + 10, y + 3, 1, 4, glass);
  r(x + 1, y + 14, 1, 9, "rgba(255,255,255,0.42)");
  r(x + 2, y + 24, 6, 1, glass);
}

function clock(s: State) {
  const cx = 166, cy = 24;
  r(cx - 6, cy - 7, 13, 15, P.woodDark);
  r(cx - 7, cy - 6, 15, 13, P.woodDark);
  r(cx - 5, cy - 6, 11, 13, P.cream);
  r(cx - 6, cy - 5, 13, 11, P.cream);
  px(cx, cy - 5, P.ink);
  px(cx, cy + 5, P.ink);
  px(cx - 5, cy, P.ink);
  px(cx + 5, cy, P.ink);
  const line = (ang: number, len: number, col: string) => {
    for (let i = 0; i <= len; i++)
      px(Math.round(cx + Math.sin(ang) * i), Math.round(cy - Math.cos(ang) * i), col);
  };
  line(((s.hour % 12) + s.minute / 60) * (Math.PI / 6), 3, P.ink);
  line(s.minute * (Math.PI / 30), 4, P.red);
}

function board(s: State, hover: boolean) {
  const x0 = 186, y0 = 10, w = 76, h = 40;
  r(x0, y0, w, h, P.wood);
  r(x0 + 2, y0 + 2, w - 4, h - 4, P.paper);
  r(x0 + 2, y0 + h - 4, w - 4, 2, "#e4dac2");
  // Avatar de la cabecera (Avatar.astro) junto al título del CV.
  const x = x0 + 6, y = y0 + 6;
  r(x + 1, y, 6, 1, P.hair);
  r(x, y + 1, 8, 2, P.hair);
  r(x + 2, y, 2, 1, P.hairLight);
  r(x, y + 3, 8, 3, P.hairDark);
  r(x + 1, y + 3, 6, 3, P.skin);
  px(x + 2, y + 4, P.eye);
  px(x + 5, y + 4, P.eye);
  r(x, y + 6, 8, 2, P.sweater);
  r(x0 + 17, y0 + 7, 18, 2, P.blueDark);
  r(x0 + 17, y0 + 12, 14, 1, P.greyDark);
  r(x0 + 6, y0 + 18, 26, 1, P.greyDark);
  r(x0 + 6, y0 + 23, 28, 1, P.greyDark);
  r(x0 + 6, y0 + 28, 21, 1, P.greyDark);
  // mini grafo
  const nodes = [
    [46, 9], [60, 14], [50, 24], [66, 28], [40, 28],
  ];
  const edges = [[0, 1], [0, 2], [1, 3], [2, 3], [2, 4]];
  for (const [a, b] of edges) {
    const [ax, ay] = nodes[a], [bx, by] = nodes[b];
    const steps = Math.max(Math.abs(bx - ax), Math.abs(by - ay));
    for (let i = 0; i <= steps; i++)
      px(x0 + Math.round(ax + ((bx - ax) * i) / steps), y0 + Math.round(ay + ((by - ay) * i) / steps), P.grey);
  }
  const active = s.reduced ? -1 : Math.floor(s.t / 700) % nodes.length;
  nodes.forEach(([nx, ny], i) => {
    const col = i === active || hover ? P.red : i % 2 ? P.teal : P.blue;
    r(x0 + nx - 1, y0 + ny - 1, 3, 3, col);
  });
  // rotuladores
  r(x0 + 8, y0 + h - 4, 6, 2, P.red);
  r(x0 + 16, y0 + h - 4, 6, 2, P.blue);
  // post-it
  r(x0 + w - 14, y0 + h - 14, 9, 9, P.yellow);
  r(x0 + w - 12, y0 + h - 11, 5, 1, "#b8932f");
  r(x0 + w - 12, y0 + h - 9, 4, 1, "#b8932f");
}

function door(s: State, hover: boolean) {
  const x0 = 280, y0 = 46, w = 32, h = 82;
  r(x0 - 2, y0 - 2, w + 4, h + 2, P.woodDark);
  r(x0, y0, w, h, P.wood);
  // Moldura fina y junta entre el marco y la hoja.
  r(x0 - 2, y0 - 2, w + 4, 1, P.woodLight);
  r(x0 - 2, y0 - 1, 1, h + 1, P.wood);
  r(x0, y0, w, 1, "#a17b48");
  r(x0, y0 + 1, 1, h - 1, "#a17b48");
  r(x0 + w - 1, y0 + 1, 1, h - 1, P.woodLight);
  r(x0, y0 + h - 1, w, 1, "#91653f");

  // Paneles poco hundidos, con un bisel de un píxel.
  for (const [top, height] of [[y0 + 4, 30], [y0 + 40, 38]]) {
    r(x0 + 4, top, w - 8, height, P.woodDark);
    r(x0 + 5, top + 1, w - 10, height - 2, "#d1ad72");
    r(x0 + 5, top + height - 1, w - 9, 1, P.woodLight);
    r(x0 + w - 5, top + 1, 1, height - 2, P.woodLight);
  }
  // Pomo de latón.
  r(x0 + 3, y0 + 52, 4, 4, "#a17b48");
  r(x0 + 3, y0 + 52, 3, 3, P.yellow);
  px(x0 + 3, y0 + 52, "#fff0ba");
  envelope(s, x0 + 9, y0 + 14, hover);
  // luz bajo la puerta por la noche
  if (s.phase !== "day") r(x0, y0 + h - 1, w, 1, P.lampLight);
}

// Sobre clavado en la puerta (Contacto). Al pasar el ratón se abre la solapa
// y asoma la carta.
function envelope(s: State, x: number, y: number, open: boolean) {
  const w = 15, h = 10;
  const back = "#e2d3b0", line = "#b59b6c", seal = P.red;
  // sombra en la puerta
  r(x + 1, y + 1, w, h, "rgba(0,0,0,0.18)");
  r(x, y, w, h, back);
  if (open) {
    // solapa abierta, hacia arriba
    for (let i = 0; i < 7; i++) r(x + i, y - 1 - i, w - 2 * i, 1, i === 0 ? line : P.cream);
    // la carta asoma y sube y baja un píxel, como invitando a sacarla
    const ly = y - (s.reduced ? 0 : Math.floor(s.t / 300) % 2);
    r(x + 2, ly - 2, w - 4, 8, "#fffdf5");
    r(x + 4, ly, 7, 1, P.greyDark);
    r(x + 4, ly + 2, 5, 1, P.grey);
    px(x + 10, ly, P.red);
    // bolsillo delantero
    r(x, y + 4, w, h - 4, P.cream);
    for (let i = 0; i < 4; i++) {
      px(x + i, y + 6 + i, line);
      px(x + w - 1 - i, y + 6 + i, line);
    }
  } else {
    r(x, y, w, h, P.cream);
    // solapa cerrada: una V hasta el sello
    for (let i = 0; i < 7; i++) {
      px(x + i, y + i, line);
      px(x + w - 1 - i, y + i, line);
    }
    // sello de lacre
    r(x + 6, y + 5, 3, 3, seal);
    px(x + 7, y + 6, P.redDark);
  }
  r(x, y + h - 1, w, 1, line);
  // chincheta
  px(x + 7, y - (open ? 8 : 1), P.blue);
}

// Rincón de los gatos, bajo la ventana: dos camas y, junto a la estantería, los
// boles de comida y agua sobre un mantel.
function petBed(x: number, y: number, rim: string, rimDark: string, rimLight: string, cushion: string, cushionDark: string) {
  r(x + 2, y + 10, 22, 1, "rgba(60,40,20,0.22)");
  r(x + 3, y, 20, 1, rimLight);
  r(x + 1, y + 1, 24, 2, rim);
  r(x, y + 3, 26, 5, rim);
  r(x + 1, y + 8, 24, 1, rimDark);
  r(x + 3, y + 9, 20, 1, rimDark);
  // cojín hundido
  r(x + 4, y + 2, 18, 1, cushionDark);
  r(x + 3, y + 3, 20, 3, cushion);
  r(x + 4, y + 3, 18, 1, cushionDark);
  // borde delantero, más alto, con costuras
  r(x + 1, y + 6, 24, 2, rim);
  for (let i = x + 3; i < x + 24; i += 3) px(i, y + 7, rimLight);
}

function bowl(s: State, x: number, y: number, col: string, colDark: string, water: boolean) {
  r(x + 1, y + 5, 9, 1, "rgba(60,40,20,0.25)");
  r(x, y + 1, 10, 3, col);
  r(x + 1, y + 4, 8, 1, colDark);
  r(x, y, 10, 1, "#ffffff");
  if (water) {
    r(x + 1, y, 8, 1, "#7cc4ee");
    const k = s.reduced ? 2 : Math.floor(s.t / 450) % 7;
    px(x + 1 + k, y, "#e6f6ff");
  } else {
    // pienso amontonado
    r(x + 2, y - 1, 6, 2, "#9a5a2c");
    r(x + 3, y - 2, 4, 1, "#9a5a2c");
    px(x + 3, y - 1, "#c4834a");
    px(x + 6, y - 1, "#c4834a");
    px(x + 4, y - 2, "#c4834a");
    px(x + 5, y, "#6e3d1c");
  }
}

function petCorner(s: State) {
  petBed(6, 125, P.teal, P.tealDark, "#7fd6cc", P.cream, "#d6c7a6");
  petBed(36, 125, P.pink, "#b0607e", "#f2b2c8", P.cream, "#d6c7a6");
  // ovillo de lana junto a la cama rosa
  r(63, 132, 4, 4, P.blue);
  r(62, 133, 6, 2, P.blue);
  px(64, 133, P.blueDark);
  px(65, 134, P.blueDark);
  r(66, 136, 4, 1, P.blue);
  // mantel y boles
  r(70, 130, 30, 7, P.yellow);
  r(70, 136, 30, 1, "#b8932f");
  for (let i = 72; i < 99; i += 4) px(i, 131, "#f3d98a");
  bowl(s, 73, 130, P.red, P.redDark, false);
  bowl(s, 87, 130, P.blue, P.blueDark, true);
}

function deskShadows() {
  // La sombra se proyecta hacia la derecha, en dirección opuesta a la ventana.
  const shade = "rgba(91, 48, 34, 0.18)";
  const contact = "rgba(69, 37, 31, 0.38)";
  r(177, 123, 97, 2, shade);
  r(174, 125, 102, 3, shade);
  r(177, 128, 27, 1, shade);
  r(220, 128, 43, 2, shade);
  r(268, 128, 7, 1, shade);
  for (const x of [174, 268]) r(x, 128, 5, 1, contact);
  r(221, 127, 9, 1, contact);
  r(227, 128, 10, 1, contact);
  for (const x of [238, 247, 256]) r(x, 128, 4, 1, contact);
}

function desk(s: State) {
  const side = "#91653f", recess = "#795439";
  // Tablero con canto biselado y sombra de los objetos sobre la madera.
  r(172, 98, 102, 3, P.woodLight);
  r(172, 100, 102, 2, P.wood);
  r(172, 102, 102, 1, side);
  r(172, 100, 1, 2, P.woodLight);
  r(272, 100, 2, 2, P.woodDark);
  const shadow = s.phase === "day" ? "rgba(91,48,34,0.28)" : "rgba(91,48,34,0.18)";
  r(175, 98, 11, 1, shadow);
  r(187, 98, 7, 1, shadow);
  r(207, 98, 26, 1, shadow);
  r(236, 98, 4, 1, shadow);

  // Patas con la cara izquierda iluminada y el extremo superior en sombra.
  for (const x of [174, 268]) {
    r(x, 103, 4, 25, P.woodDark);
    r(x, 105, 1, 22, P.wood);
    r(x + 3, 103, 1, 25, side);
    r(x, 103, 4, 2, side);
    r(x, 127, 4, 1, side);
  }

  // Cajonera suspendida con lateral oscuro y tiradores de latón.
  r(180, 103, 24, 22, side);
  r(180, 103, 22, 21, P.wood);
  r(180, 104, 1, 20, P.woodLight);
  r(180, 103, 24, 2, "rgba(56,30,37,0.24)");
  for (const y of [106, 115]) {
    r(182, y, 18, 8, recess);
    r(182, y, 17, 7, P.woodDark);
    r(182, y, 17, 1, P.woodLight);
    r(182, y + 1, 1, 6, P.wood);
    r(189, y + 4, 4, 1, side);
    r(189, y + 3, 4, 1, P.yellow);
    px(189, y + 3, "#fff0ba");
  }
}

function lamp(s: State) {
  const on = s.phase !== "day";
  // Brazos macizos de metal mate y articulaciones redondeadas.
  const metal = "#85899f", shade = "#696b83", light = "#a9afbf";
  r(174, 96, 11, 2, shade);
  r(175, 95, 9, 2, metal);
  r(178, 91, 3, 4, metal);
  for (let i = 0; i < 16; i++) {
    r(169 + Math.floor(i / 2), 76 + i, 3, 1, metal);
    r(170 + i, 76 - Math.floor(i / 2), 1, 3, metal);
  }
  for (const [x, y] of [[170, 77], [178, 91], [184, 70]]) {
    r(x - 2, y - 1, 5, 3, shade);
    r(x - 1, y - 2, 3, 5, shade);
    r(x - 1, y - 1, 3, 3, metal);
    px(x, y, light);
  }
  r(184, 67, 4, 6, metal);
  r(182, 72, 7, 4, metal);
  r(181, 73, 9, 3, metal);
  r(180, 75, 11, 2, shade);
  r(181, 75, 8, 1, metal);
  r(182, 73, 2, 2, light);
  r(181, 77, 9, 1, on ? P.lampLight : metal);
  if (on) r(183, 77, 5, 1, "#fffad9");
}

function monitor(s: State, hover: boolean) {
  const x0 = 196, y0 = 62, w = 40, h = 28;
  r(x0 - 2, y0 - 2, w + 4, h + 4, P.ink2);
  r(x0, y0, w, h, "#121022");
  // líneas de código que suben
  const lines = 9;
  const scroll = s.reduced ? 0 : Math.floor(s.t / 260);
  const rand = rng(99);
  const code: { indent: number; len: number; col: string }[] = [];
  for (let i = 0; i < 64; i++)
    code.push({
      indent: ((rand() * 4) | 0) * 3,
      len: 6 + ((rand() * 22) | 0),
      col: [P.teal, P.pink, P.yellow, P.cream, P.blue, P.green][(rand() * 6) | 0],
    });
  for (let i = 0; i < lines; i++) {
    const l = code[(scroll + i) % code.length];
    r(x0 + 3 + l.indent, y0 + 3 + i * 3, Math.min(l.len, w - 6 - l.indent), 1, l.col);
  }
  if (Math.floor(s.t / 500) % 2 === 0) r(x0 + 3, y0 + 3 + lines * 3 - 3 + 1, 3, 1, P.cream);
  if (hover) {
    r(x0 + 1, y0 + 1, w - 2, 1, P.lamp);
    r(x0 + 1, y0 + h - 2, w - 2, 1, P.lamp);
  }
  // pie y teclado
  r(x0 + 17, y0 + h + 2, 6, 6, P.ink2);
  r(x0 + 12, y0 + h + 7, 16, 2, P.ink2);
  r(206, 96, 26, 2, P.greyDark);
  for (let x = 207; x < 231; x += 3) r(x, 96, 2, 1, P.grey);
  // ratón
  r(236, 96, 3, 2, P.grey);
}

// Taza de café a la izquierda del monitor, bajo la lámpara.
function mug(s: State) {
  const x = 186, y = 92;
  r(x, y, 6, 6, P.red);
  r(x + 6, y + 1, 2, 3, P.red);
  px(x + 6, y + 2, P.redDark);
  r(x, y, 6, 1, "#5a2a20");
  r(x + 1, y + 1, 1, 4, "#e07a6c");
  // el vapor sube poco: justo encima está la pantalla de la lámpara
  if (!s.reduced)
    for (let i = 0; i < 3; i++) {
      const k = (s.t / 90 + i * 6) % 18;
      const sx = x + 2 + Math.round(Math.sin(s.t / 300 + i) * 1.4);
      px(sx, y - 2 - k / 3, `rgba(255,255,255,${0.5 - k / 36})`);
    }
}

function chair() {
  // Respaldo acolchado, asiento y columna de altura regulable.
  r(256, 83, 4, 25, P.ink2);
  r(255, 84, 3, 18, P.sweaterLight);
  r(256, 82, 3, 1, P.greyDark);
  r(255, 84, 1, 13, P.greyDark);
  r(237, 107, 22, 4, P.ink2);
  r(236, 108, 22, 2, P.sweaterLight);
  r(247, 111, 2, 10, P.grey);
  r(246, 116, 4, 7, P.greyDark);
  r(244, 122, 8, 2, P.greyDark);
  r(238, 123, 20, 2, P.sweaterLight);
  for (const x of [238, 247, 256]) {
    r(x, 125, 3, 3, P.ink);
    px(x + 1, 126, P.greyDark);
  }
}

// El flequillo y los cascos cambian de posición al girar la cabeza.
function portrait(y: number, looking: boolean, blink: boolean) {
  r(241, y + 4, 11, 9, P.skin);
  r(242, y + 13, 9, 1, P.skin);
  r(243, y + 14, 6, 1, P.skin);
  r(241, y + 1, 11, 1, P.hair);
  r(240, y + 2, 13, 3, P.hair);
  r(242, y, 3, 1, P.hair);
  r(241, y + 2, 4, 1, P.hairLight);
  px(245, y + 1, P.hairLight);
  r(240, y + 5, 4, 1, P.hair);
  px(242, y + 6, P.hairDark);
  r(245, y + 5, 2, 1, P.hairDark);
  r(239, y + 4, 2, 2, P.hair);
  if (looking) {
    // Tres cuartos: se ve el ojo lejano y el auricular queda más atrás.
    r(250, y + 5, 3, 6, P.hair);
    px(251, y + 11, P.hairDark);
    r(243, y + 12, 2, 1, P.mouth);
    px(245, y + 11, P.mouth);
  } else {
    r(249, y + 5, 4, 5, P.hair);
    r(250, y + 10, 2, 1, P.hairDark);
    px(240, y + 10, P.skin);
    r(242, y + 12, 2, 1, P.mouth);
  }
  const ear = looking ? 249 : 246;
  r(looking ? ear - 2 : ear, y, 4, 1, P.ink2);
  r(ear + 1, y + 1, 2, 5, P.ink2);
  r(ear, y + 6, 4, 5, P.ink2);
  r(ear + 1, y + 7, 2, 3, P.sweaterLight);
  px(ear + 1, y + 7, P.greyDark);

  for (const x of looking ? [242, 246] : [242]) {
    if (blink) r(x, y + 9, 2, 1, P.ink);
    else {
      r(x, y + 8, 2, 2, P.eye);
      px(looking ? x + 1 : x, y + 9, P.ink);
    }
  }
}

function person(s: State) {
  const looking = s.hover !== null;
  const breathe = s.reduced ? 0 : Math.floor(s.t / 1500) % 2;
  const y = 65 + breathe;

  // Piernas escalonadas, con la más alejada en sombra.
  r(224, 103, 18, 5, P.jeansDark);
  r(224, 105, 6, 18, P.jeansDark);
  // El pantalón cubre la caña de las botas.
  const leather = "#874b31", shade = "#603323", sole = "#321f21";
  r(223, 123, 7, 3, shade);
  r(221, 124, 4, 2, shade);
  r(222, 124, 3, 1, leather);
  r(221, 126, 9, 1, sole);
  // Pernera holgada con un pliegue sobre la bota.
  r(231, 101, 22, 7, P.jeans);
  r(230, 102, 7, 12, P.jeans);
  r(231, 113, 7, 10, P.jeans);
  r(232, 101, 10, 1, P.jeansLight);
  r(230, 103, 1, 7, P.jeansLight);
  r(236, 107, 15, 1, P.jeansDark);
  r(236, 108, 1, 7, P.jeansDark);
  r(237, 115, 1, 7, P.jeansDark);
  r(231, 118, 3, 1, P.jeansLight);
  r(230, 120, 8, 3, P.jeans);
  r(230, 121, 5, 1, P.jeansLight);
  r(235, 122, 3, 1, P.jeansDark);
  r(231, 123, 6, 4, leather);
  r(229, 124, 4, 3, leather);
  r(227, 125, 4, 2, leather);
  r(228, 125, 3, 1, "#bf7950");
  r(235, 123, 2, 4, shade);
  r(227, 127, 10, 1, sole);

  // Jersey de cuello redondo con bajo de canalé.
  const highlight = "#af7955", fabric = "#855337", fold = "#623924", seam = "#442722";
  r(245, y + 15, 5, 4, P.skinDark);
  r(243, y + 19, 10, 16 - breathe, fabric);
  r(242, y + 21, 1, 15 - breathe, fold);
  r(252, y + 21, 1, 15 - breathe, fold);
  r(244, y + 18, 8, 1, highlight);
  r(245, y + 18, 5, 1, fold);
  r(246, y + 19, 3, 1, fold);
  r(243, 100, 10, 3, fold);
  for (let x = 244; x < 252; x += 2) r(x, 100, 1, 2, fabric);
  portrait(y + 2, looking, !s.reduced && s.t % 4100 >= 3980);

  // El brazo del fondo alterna entre teclear y saludar.
  const key = looking || s.reduced ? 0 : Math.floor(s.t / 155) % 2;
  if (looking) {
    const wave = s.reduced ? 0 : Math.round(Math.sin(s.t / 190));
    r(234, 88, 10, 3, fold);
    r(232, 83, 4, 8, fold);
    r(232, 84, 3, 6, fabric);
    r(232, 82, 4, 2, highlight);
    r(232 + wave, 78, 4, 4, P.skin);
    r(232 + wave, 77, 3, 2, P.skin);
    r(233 + wave, 76, 2, 2, P.skin);
    r(236 + wave, 79, 1, 2, P.skinDark);
  } else {
    r(226, 92, 18, 3, fold);
    r(228, 93, 16, 1, seam);
    r(226, 92, 2, 3, highlight);
    r(222, 93 + key, 4, 2, P.skinDark);
    px(222, 95 + key, P.skinDark);
  }
  // Manga en primer plano, con el codo apoyado en la mesa.
  r(246, y + 21, 4, 11 - breathe, fold);
  r(245, y + 21, 4, 10 - breathe, highlight);
  r(246, y + 20, 3, 1, highlight);
  r(246, y + 23, 3, 8 - breathe, fabric);
  r(231, 93, 18, 5, fabric);
  r(232, 93, 14, 1, highlight);
  r(231, 97, 17, 1, fold);
  r(232, 94, 1, 4, fold);
  r(230, 94, 2, 4, fabric);
  px(231, 96, seam);
  r(226, 95 - key, 4, 2, P.skin);
  px(225, 96 - key, P.skin);
  px(228, 96 - key, P.skinDark);
}

function plant(s: State) {
  // Terracota con base estrecha, borde saliente y luz desde la ventana.
  const clay = "#bd503d", shade = "#803238";
  r(154, 120, 14, 7, P.redDark);
  r(155, 127, 12, 5, P.redDark);
  r(155, 121, 8, 6, clay);
  r(156, 127, 7, 4, clay);
  r(155, 122, 2, 5, "#dc704e");
  r(156, 127, 1, 3, "#dc704e");
  r(166, 121, 2, 6, shade);
  r(165, 127, 2, 5, shade);
  r(155, 131, 12, 1, shade);
  r(154, 120, 14, 1, shade);
  r(153, 117, 16, 3, P.red);
  r(153, 117, 16, 1, "#f18b60");
  r(166, 118, 3, 2, P.redDark);
  r(155, 117, 12, 1, "#673d31");
  const sway = s.reduced ? 0 : Math.round(Math.sin(s.t / 900) * 1.2);
  const leaves = [
    [156, 100, 3, 14], [160, 94, 3, 20], [164, 102, 3, 12], [152, 104, 4, 3], [165, 98, 5, 3], [157, 96, 3, 3],
  ];
  leaves.forEach(([x, y, w, h], i) => {
    const left = x + (i % 2 ? sway : 0);
    r(left, y + 3, w, h, i % 3 ? P.green : P.greenDark);
    r(left, y + 3, 1, h, i % 3 ? "#96c763" : P.green);
    if (h > 3) r(left + w - 1, y + 5, 1, h - 2, P.greenDark);
  });
}

function rug() {
  r(40, 146, 112, 22, P.redDark);
  r(36, 148, 120, 18, P.redDark);
  r(44, 149, 104, 16, P.red);
  for (let x = 48; x < 146; x += 8) {
    r(x, 152, 4, 2, P.yellow);
    r(x + 4, 160, 4, 2, P.yellow);
  }
  for (let x = 38; x < 156; x += 3) {
    px(x, 145, P.cream);
    px(x, 168, P.cream);
  }
}

// Gatos al estilo de la referencia: contorno en el tono de sombra del pelaje, cabeza grande de frente,
// orejas con rosa, ojos grandes y rayas de atigrado.
export type Fur = { o: string; b: string; d: string; l: string; s: string; w: string; e: string };
export const ORANGE: Fur = { o: "#4a2618", b: "#d98a42", d: "#b86e30", l: "#eeb578", s: "#9c5524", w: "#f6d2a2", e: "#9bd15a" };
export const GREY: Fur = { o: "#24212c", b: "#7d7a88", d: "#66636f", l: "#a5a2b0", s: "#45424f", w: "#c9c6d2", e: "#e0d25a" };

// Leyenda: o contorno, b pelo, d sombra, l luz, s raya, w hocico/pecho claro,
// p rosa (orejas), n nariz, e ojo, i pupila, k ojo cerrado.

// Cabeza de frente (11 × 9). Ojos abiertos.
const HEAD = [
  "..o.....o..",
  ".opo...opo.",
  "obpbooobpbo",
  "obbbsbsbbbo",
  "obbbbsbbbbo",
  "obeebbbeebo",
  "obeiwnwiebo",
  "obbbwwwbbbo",
  ".ooooooooo.",
];
// Dormida: ojos cerrados.
export const HEAD_ZZZ = [
  ...HEAD.slice(0, 5),
  "obbbbbbbbbo",
  "obkkwnwkkbo",
  "obbbwwwbbbo",
  ".ooooooooo.",
];

// Tumbado como un pan (26 × 11), la cabeza a la izquierda; la cola, rayada, por debajo.
export const LOAF = [
  "..........................",
  "..........................",
  "..........ooooooooooo.....",
  "..........obbsbbbsbbbboo..",
  "..........bsbbbsbbbsbbbbo.",
  "..........bsbbbsbbbsbbbbbo",
  "..........bbbbbbbbbbbbbbbo",
  "..........bbbbbbbbbbbbbbdo",
  ".........obbbbbbbbbbbbbbdo",
  ".ollollo.dddbsbsbsbsbsbbdo",
  ".oooooooooooooooooooooooo.",
];

// Hecho una bola (22 × 11): lomo redondo, la cabeza apoyada delante.
export const BALL = [
  "........oooooooo......",
  "......oobsbbbsbboo....",
  ".....obbsbbbsbbbsbo...",
  "....obbbsbbbsbbbsbbo..",
  "....obbbsbbbsbbbsbbbo.",
  "....obbbbbbbbbbbbbbbbo",
  "....obbbbbbbbbbbbbbbbo",
  "....obbbbbbbbbbbbbbbdo",
  "....obbbbbbbbbbbbbbbdo",
  "...ollsbbsbbsbbsbbbddo",
  "....oooooooooooooooooo",
];

// Sentado de frente (17 × 17), con la cola rodeando el costado.
const SIT = [
  ".................",
  ".................",
  ".................",
  ".................",
  ".................",
  ".................",
  ".................",
  ".................",
  ".................",
  "..obbwwwwwbbo..o.",
  "..obswwwwwsbo.obo",
  ".obbswwwwwsbbooso",
  ".obbsbwwwbsbboobo",
  ".obbbbbwbbbbboobo",
  ".obbbbbbbbbbbbbbo",
  ".obblllolllbbbbo.",
  "..ooooooooooooo..",
];

// Estirándose (30 × 16): el trasero arriba, la cola levantada y el lomo grueso;
// la cabeza baja y las patas delanteras estiradas por delante.
// Estirándose (30 × 16): el trasero arriba con la cola levantada, el lomo
// bajando hasta el pecho, que casi toca el suelo, y las patas delanteras estiradas.
const STRETCH = [
  "..............................",
  "..............................",
  "...................oooooooobo.",
  "...............oooobbbbsbbbbo.",
  "............ooosbbbsbbbsbbbbo.",
  "..........oobbbsbbbsbbbsbbbbo.",
  ".........obbbbbsbbbsbbbsbbbbo.",
  ".........obbbbbsbbbsbbbsbbbbo.",
  "........obbbbbbbbbbbbbbbbbbdo.",
  "........obbbbbbbbbddooobbobbo.",
  "........obbbbbbbddooo.obbobbo.",
  "........obbbbbddooo...obbobbo.",
  "........obbbddooo.....obbobbo.",
  "........obbdoo........osbosbo.",
  "......................ollollo.",
  "......................ooooooo.",
];
const STRETCH_TAIL = [".o.", "obo", "oso", "obo"];
// Patas delanteras estiradas, por delante del pecho, con los dedos claros.
const PAWS = [
  "oooooooo......",
  "olblbbbbbbbbbo",
  "oooooooooooooo",
];

let flipW = 0; // ancho del dibujo cuando el gato mira al otro lado (0 = sin girar)
let flipX = 0;
function pixmap(x: number, y: number, map: string[], f: Fur) {
  const col: Record<string, string> = {
    o: f.d, b: f.b, d: f.d, l: f.l, s: f.s, w: f.w, p: P.pink, n: P.pink, e: f.e, i: P.ink, k: f.o,
  };
  map.forEach((row, j) => {
    for (let i = 0; i < row.length; i++) {
      const ch = row[i];
      if (ch === ".") continue;
      const gx = flipW ? flipX + flipW - 1 - (x - flipX + i) : x + i;
      px(gx, y + j, col[ch]);
    }
  });
}

// Durmiendo (pan o bola). Al respirar, el lomo sube un píxel.
function sleeping(s: State, x: number, y: number, f: Fur, phase: number, ball: boolean) {
  const br = s.reduced ? 0 : Math.floor((s.t + phase) / 1100) % 2;
  if (ball) {
    pixmap(x + 2, y - 1 - br, BALL.slice(0, 5), f);
    pixmap(x + 2, y - 1 + 5, BALL.slice(5), f);
    if (br) pixmap(x + 2, y + 3, [BALL[4]], f);
    pixmap(x + 2, y + 1, HEAD_ZZZ, f);
  } else {
    pixmap(x, y - 1 - br, LOAF.slice(0, 6), f);
    pixmap(x, y - 1 + 6, LOAF.slice(6), f);
    if (br) pixmap(x, y + 4, [LOAF[5]], f);
    pixmap(x, y - 1, HEAD_ZZZ, f);
  }
}

// Estirándose. La cola se balancea y las patas delanteras abren los dedos.
function stretching(s: State, x: number, y: number, f: Fur, k: number) {
  const sx = x - 2, sy = y - 6;
  const sway = s.reduced ? 0 : Math.round(Math.sin(k / 260));
  // al principio y al final baja y sube el trasero un píxel: se nota el esfuerzo
  const deep = !s.reduced && k > 300 && k < STRETCH_MS - 300 ? 1 : 0;
  pixmap(sx, sy + 9, STRETCH.slice(9), f);
  pixmap(sx, sy + 1 - deep, STRETCH.slice(0, 9), f);
  pixmap(sx + 26 + sway, sy - 1 - deep, STRETCH_TAIL.slice(0, 2), f);
  pixmap(sx + 26, sy + 1 - deep, STRETCH_TAIL.slice(2), f);
  pixmap(sx + 2, sy + 4, HEAD_ZZZ, f);
  pixmap(sx, sy + 13, PAWS, f);
}

function sitting(s: State, x: number, y: number, f: Fur) {
  const sx = x + 5, sy = y - 7;
  pixmap(sx, sy, SIT, f);
  pixmap(sx + 2, sy, HEAD, f);
  // la punta de la cola se mueve
  if (!s.reduced && Math.floor(s.t / 350) % 2) pixmap(sx + 16, sy + 8, ["o"], f), pixmap(sx + 15, sy + 9, ["b"], f);
}

// Lo que hace cada gato: duerme (pan o bola) y, al pulsarlo o de vez en
// cuando, se estira y (si lo has despertado tú) se sienta un momento.
export type CatAnim = { start: number; ball: boolean; sit: boolean };
export const STRETCH_MS = 2400;
export const SIT_MS = 1600;

function cat(s: State, a: CatAnim, x: number, y: number, f: Fur, phase: number, flip: boolean) {
  const k = s.t - a.start;
  flipW = flip ? 30 : 0;
  flipX = x - 2;
  let sleeps = false;
  if (a.start && k >= 0 && k < STRETCH_MS) stretching(s, x, y, f, k);
  else if (a.start && a.sit && k >= 0 && k < STRETCH_MS + SIT_MS) sitting(s, x, y, f);
  else {
    sleeping(s, x, y, f, phase, a.ball);
    sleeps = true;
  }
  flipW = 0;
  return sleeps;
}

// Los dos gatos en la alfombra: el gris detrás (mirando a la derecha), el naranja delante.
function cats2(s: State) {
  const o = cats.orange, g = cats.grey;
  for (const { x, y } of [g, o]) r(x + 3, y + 9, 21, 2, "rgba(54,24,39,0.24)");
  const gSleeps = cat(s, s.cat.grey, g.x, g.y, GREY, 550, true);
  const oSleeps = cat(s, s.cat.orange, o.x, o.y, ORANGE, 0, false);
  // zetas sobre la cabeza del que duerma
  if (!s.reduced && (gSleeps || oSleeps)) {
    const [zx0, zy0, dir] = gSleeps ? [g.x + 24, g.y - 4, 1] : [o.x - 2, o.y - 4, -1];
    const z = (s.t / 1200) % 3;
    for (let i = 0; i < 3; i++) {
      const k = (z + i) % 3;
      const zx = zx0 + dir * k * 3, zy = zy0 - k * 5;
      const col = `rgba(70,96,140,${1 - k / 3})`;
      r(zx, zy, 3, 1, col);
      px(zx + 1, zy + 1, col);
      r(zx, zy + 2, 3, 1, col);
    }
  }
}

function roomShadows(s: State) {
  // Relieve sobre la pared y sombra bajo el alféizar y los muebles.
  const cast = s.phase === "day" && !s.rainy ? "rgba(41,32,58,0.17)" : "rgba(41,32,58,0.11)";
  const contact = "rgba(55,30,38,0.24)";
  r(0, 4, W, 2, cast);
  r(0, 128, W, 2, cast);
  r(0, 128, W, 1, contact);
  r(17, 18, 83, 65, cast);
  r(21, 83, 75, 4, cast);
  r(19, 84, 74, 1, contact);
  r(161, 19, 15, 15, cast);
  r(188, 12, 76, 40, cast);
  r(280, 46, 36, 82, cast);
  r(107, 40, 48, 88, cast);
  r(103, 130, 52, 2, cast);
  r(102, 130, 49, 1, contact);
  r(157, 130, 16, 2, cast);
  r(155, 132, 16, 1, cast);
  r(155, 132, 12, 1, contact);
  r(39, 150, 119, 17, cast);
  r(42, 167, 112, 2, cast);
  r(73, 135, 29, 3, cast);
  for (const x of [6, 36]) r(x + 3, 133, 25, 3, cast);
}

function sunlight(s: State) {
  if (s.phase !== "day" || s.rainy) return;

  // El haz mantiene la inclinación de las nueve durante todo el día.
  const slope = 0.565;
  const offset = (y: number) => Math.round(Math.max(0, y - 76) * slope);
  const spread = (y: number) => Math.round(Math.max(0, y - 76) * 0.1);
  c.save();
  const glow = c.createLinearGradient(0, 69, 0, 163);
  glow.addColorStop(0, "rgba(255,249,193,0)");
  glow.addColorStop(0.28, "rgba(255,249,193,0.38)");
  glow.addColorStop(1, "rgba(255,239,167,0)");
  // Suavizar los bordes en escalones de píxeles, también sobre la alfombra.
  const beamRow = (y: number) => {
    const extra = spread(y);
    const x = 26 + offset(y) - extra;
    const width = 60 + 2 * extra;
    for (let inset = -3; inset <= 3; inset += 2) {
      c.fillRect(x + inset, y, width - 2 * inset, 1);
    }
  };
  c.globalAlpha = 0.25;
  c.fillStyle = glow;
  for (let y = 69; y < 163; y++) beamRow(y);
  c.fillStyle = "rgba(255,236,147,0.43)";
  for (let y = 137; y < 168; y++) {
    c.globalAlpha = Math.min(1, (y - 136) / 4, (168 - y) / 4) / 4;
    beamRow(y);
  }
  if (!s.reduced) {
    const rand = rng(5);
    for (let i = 0; i < 22; i++) {
      const y = 76 + rand() * 74 + Math.cos(s.t / 1700 + i) * 4;
      const x = 28 + offset(y) - spread(y) + rand() * (55 + 2 * spread(y)) + Math.sin(s.t / 2200 + i) * 3;
      c.globalAlpha = 0.6 + 0.35 * Math.sin(s.t / 900 + i);
      px(x, y, "#fffbd5");
    }
  }
  c.restore();
}

// ---------- luz ----------

let lightCanvas: HTMLCanvasElement | null = null;

function lighting(s: State) {
  const dark = s.phase === "night" ? 0.58 : s.phase === "dusk" ? 0.28 : 0;
  if (!dark) return;
  if (!lightCanvas) {
    lightCanvas = document.createElement("canvas");
    lightCanvas.width = W;
    lightCanvas.height = H;
  }
  const l = lightCanvas.getContext("2d")!;
  l.globalCompositeOperation = "source-over";
  l.clearRect(0, 0, W, H);
  l.fillStyle = s.phase === "night" ? `rgba(14,10,40,${dark})` : `rgba(60,30,80,${dark})`;
  l.fillRect(0, 0, W, H);
  l.globalCompositeOperation = "destination-out";
  const flick = s.reduced ? 1 : 0.96 + Math.sin(s.t / 90) * 0.02 + Math.sin(s.t / 37) * 0.02;
  const hole = (x: number, y: number, rad: number, a: number) => {
    const g = l.createRadialGradient(x, y, 0, x, y, rad);
    g.addColorStop(0, `rgba(0,0,0,${a})`);
    g.addColorStop(1, "rgba(0,0,0,0)");
    l.fillStyle = g;
    l.fillRect(x - rad, y - rad, rad * 2, rad * 2);
  };
  const night = s.phase === "night";
  hole(56, 50, 40, 0.5);
  l.save();
  l.translate(0, deskDepth);
  hole(185, 88, (night ? 76 : 56) * flick, 1);
  if (night) hole(185, 98, 31, 0.85);
  hole(216, 76, 34, 0.7);
  l.restore();
  c.drawImage(lightCanvas, 0, 0);
  c.save();
  c.translate(0, deskDepth);
  // Halo cálido y haz que se abre sobre la mesa.
  const g = c.createRadialGradient(185, 81, 1, 185, 81, 39);
  g.addColorStop(0, night ? "rgba(255,209,127,0.38)" : "rgba(255,190,110,0.24)");
  g.addColorStop(1, "rgba(255,190,110,0)");
  c.fillStyle = g;
  c.fillRect(146, 42, 78, 78);
  for (let i = 0; i <= 21; i++) {
    const spread = Math.floor(i / 2);
    const alpha = (night ? 0.34 : 0.17) * (1 - i / 30);
    r(181 - spread, 78 + i, 9 + spread + Math.min(spread, 4), 1, `rgba(255,233,163,${alpha})`);
  }
  r(172, 98, 25, 1, night ? "#fff0ba" : P.lampLight);
  c.restore();
}

// ---------- selección ----------

function brackets(h: Hotspot, t: number, reduced: boolean) {
  const o = reduced ? 0 : Math.floor(t / 250) % 2;
  const x0 = h.x - 1 - o, y0 = h.y - 1 - o, x1 = h.x + h.w + o, y1 = h.y + h.h + o;
  const L = 5;
  const col = P.lampLight;
  for (const [x, y, sx, sy] of [[x0, y0, 1, 1], [x1, y0, -1, 1], [x0, y1, 1, -1], [x1, y1, -1, -1]]) {
    r(sx > 0 ? x : x - L + 1, y, L, 1, col);
    r(x, sy > 0 ? y : y - L + 1, 1, L, col);
  }
}

// Si hay un sprite para ese objeto, se dibuja ese; si no, el procedural.
function sprite(s: State, id: string, x: number, y: number, fallback: () => void, frames = 1, fps = 4) {
  const img = s.sprites[id];
  if (!img) return fallback();
  const fw = img.width / frames;
  const f = s.reduced ? 0 : Math.floor((s.t / 1000) * fps) % frames;
  c.drawImage(img, f * fw, 0, fw, img.height, x, y, fw, img.height);
}

export function draw(ctx: CanvasRenderingContext2D, s: State) {
  c = ctx;
  c.imageSmoothingEnabled = false;
  if (s.sprites.background) c.drawImage(s.sprites.background, 0, 0);
  else {
    wall();
    floor();
  }
  roomShadows(s);
  sprite(s, "window", 10, 14, () => windowFrame(s));
  sprite(s, "shelf", 100, 24, () => shelf(s, s.hover === "shelf"));
  sprite(s, "clock", 159, 17, () => clock(s));
  sprite(s, "board", 186, 10, () => board(s, s.hover === "board"));
  sprite(s, "door", 278, 44, () => door(s, s.hover === "door"));
  sprite(s, "pets", 6, 124, () => petCorner(s));
  sprite(s, "rug", 36, 145, rug);
  sunlight(s);
  sprite(s, "plant", 152, 94, () => plant(s), 2, 2);
  c.save();
  c.translate(0, deskDepth);
  deskShadows();
  sprite(s, "desk", 172, 98, () => desk(s));
  sprite(s, "lamp", 176, 76, () => lamp(s));
  sprite(s, "monitor", 194, 60, () => monitor(s, s.hover === "pc"));
  sprite(s, "mug", 186, 86, () => mug(s));
  sprite(s, "chair", 236, 82, chair);
  sprite(s, s.hover ? "player-look" : "player", 222, 66, () => person(s), 2, 6);
  c.restore();
  sprite(s, "cats", 66, 132, () => cats2(s), 2, 2);
  lighting(s);
  const h = hotspots.find((h) => h.id === s.hover);
  if (h) brackets(h, s.t, s.reduced);
}
