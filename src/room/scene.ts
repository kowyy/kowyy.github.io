// Escena de la habitación: 320 × 180 píxeles lógicos.
// Cada objeto interactivo tiene un rectángulo (x, y, w, h) en esos píxeles.
// Los enlaces <a> de Room.astro se colocan con estos mismos rectángulos en %,
// así que se pueden pulsar aunque el JavaScript no cargue.

export const W = 320;
export const H = 180;

export type Hotspot = {
  id: string;
  href: string;
  label: string;
  hint: string;
  x: number;
  y: number;
  w: number;
  h: number;
};

export const hotspots: Hotspot[] = [
  { id: "pc", href: "/proyectos", label: "Proyectos", hint: "El ordenador", x: 192, y: 58, w: 48, h: 42 },
  { id: "shelf", href: "/apuntes", label: "Apuntes y papers", hint: "La estantería", x: 100, y: 34, w: 52, h: 94 },
  { id: "board", href: "/sobre-mi", label: "Sobre mí · CV", hint: "La pizarra", x: 184, y: 8, w: 80, h: 44 },
  { id: "door", href: "/contacto", label: "Contacto", hint: "La puerta", x: 278, y: 44, w: 36, h: 86 },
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
