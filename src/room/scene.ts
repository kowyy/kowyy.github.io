// Escena de la habitación: 320 × 180 píxeles lógicos.
// Cada objeto interactivo tiene un rectángulo (x, y, w, h) en esos píxeles.
// Los enlaces <a> de Room.astro se colocan con estos mismos rectángulos en %,
// así que se pueden pulsar aunque el JavaScript no cargue.

export const W = 320;
export const H = 180;

// Distancia desde el rodapié hasta los apoyos del escritorio, en píxeles.
export const deskDepth = 6;

// Textos y enlaces de cada objeto: en src/i18n.ts (hotspots y routes).
export type Hotspot = {
  id: "pc" | "shelf" | "board" | "door";
  route: "projects" | "notes" | "about" | "contact";
  x: number;
  y: number;
  w: number;
  h: number;
};

export const hotspots: Hotspot[] = [
  { id: "pc", route: "projects", x: 192, y: 58 + deskDepth, w: 48, h: 42 },
  { id: "shelf", route: "notes", x: 100, y: 34, w: 52, h: 94 },
  { id: "board", route: "about", x: 184, y: 8, w: 80, h: 44 },
  { id: "door", route: "contact", x: 278, y: 44, w: 36, h: 86 },
];

export const pct = (h: Hotspot) => ({
  left: `${(h.x / W) * 100}%`,
  top: `${(h.y / H) * 100}%`,
  width: `${(h.w / W) * 100}%`,
  height: `${(h.h / H) * 100}%`,
});

// Los dos gatos de la alfombra, acurrucados: (x, y) es donde se dibuja cada uno;
// el rectángulo es la zona que se puede pulsar para despertarlo.
export const cats = {
  orange: { x: 70, y: 150, hit: { x: 66, y: 146, w: 28, h: 16 } },
  grey: { x: 84, y: 143, hit: { x: 94, y: 138, w: 18, h: 12 } },
};

export const pctRect = (h: { x: number; y: number; w: number; h: number }) =>
  `left:${(h.x / W) * 100}%;top:${(h.y / H) * 100}%;width:${(h.w / W) * 100}%;height:${(h.h / H) * 100}%`;
