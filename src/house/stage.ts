// Una habitación suelta: el trozo dibujado de una planta, sin texto ni ascensor. La usan los
// índices de proyectos y de apuntes (src/components/Stage.astro).
import { drawFloor, prepare, type Floor } from "./floors";
import { onArt } from "./rooms";
import { ROOM_H, STAGE_W, STAGE_X } from "./plan";

const CROSS = 220;

export function mountStage(cv: HTMLCanvasElement, first: Floor) {
  const c = cv.getContext("2d")!;
  const before = document.createElement("canvas");
  before.width = STAGE_W; before.height = ROOM_H;
  const reduced = matchMedia("(prefers-reduced-motion: reduce)");
  let floor = first, since = performance.now(), last = 0, raf = 0, dirty = true, visible = true, crossing = false;

  function frame(now: number) {
    raf = 0;
    const still = reduced.matches;
    if (dirty || now - last > (crossing ? 30 : 82)) {
      last = now;
      dirty = false;
      c.setTransform(1, 0, 0, 1, -STAGE_X, 0);
      drawFloor(c, floor, still ? 0 : Math.max(0, now - since), 1, still);
      c.setTransform(1, 0, 0, 1, 0, 0);
      // la habitación anterior se funde con la nueva
      const u = still ? 1 : (now - since) / CROSS;
      if (crossing && u < 1) {
        c.globalAlpha = 1 - Math.max(0, u);
        c.drawImage(before, 0, 0);
        c.globalAlpha = 1;
      } else crossing = false;
    }
    if (!still && visible && !document.hidden) wake();
  }
  function wake() { raf ||= requestAnimationFrame(frame); }
  const redraw = () => { dirty = true; wake(); };

  new IntersectionObserver(([e]) => { visible = e.isIntersecting; if (visible) redraw(); }).observe(cv);
  document.addEventListener("visibilitychange", redraw);
  reduced.addEventListener("change", redraw);
  onArt.ready = redraw;
  wake();
  (window.requestIdleCallback ?? setTimeout)(() => prepare());

  return {
    show(next: Floor) {
      if (next === floor) return;
      before.getContext("2d")!.drawImage(cv, 0, 0);
      floor = next;
      since = performance.now();
      crossing = true;
      redraw();
    },
    /** Asoma una pieza de la estantería */
    point(i?: number) { floor.hot = i; redraw(); },
  };
}

/**
 * Sigue la fila que se señala o recibe el foco. `mark` va al instante, para que el resaltado no se
 * despegue del ratón; `pick` (habitación y texto) espera a que se pare, sin saltar por las que solo se cruzan.
 * Sin `mark`, `pick` también va al instante: en los apuntes la habitación no cambia y no hay nada que esperar.
 */
export function onPoint(rows: HTMLElement[], pick: (row: HTMLElement) => void, mark?: (row: HTMLElement) => void) {
  let timer = 0;
  for (const row of rows) {
    row.addEventListener("pointerenter", (e) => {
      if (e.pointerType === "touch") return;
      if (!mark) return pick(row);
      mark(row);
      clearTimeout(timer);
      timer = window.setTimeout(() => pick(row), 90);
    });
    row.addEventListener("focusin", () => { clearTimeout(timer); mark?.(row); pick(row); });
  }
}
