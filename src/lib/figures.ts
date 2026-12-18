// Numera las figuras de un apunte o proyecto en orden: "fig. N - pie".
// Cuenta imágenes sueltas, <figure> (las figuras interactivas de lab/, los
// grafos...) y los widgets de Journey. El pie va siempre fuera, debajo de la
// caja: se saca el <figcaption> que tuviera (o, si no tiene, se usa su título).
// Si la figura trae su propio hueco para el número ([data-fig-slot], como la
// galería de Journey), se pone ahí. Para dejar algo sin número: data-fig="none".

const WIDGETS = "journey-lanes, journey-merge, journey-replay, journey-sync";

/** Pie de una imagen: su title o su alt, salvo que el alt sea solo un nombre de archivo. */
export const captionOf = (img: HTMLImageElement) => {
  const alt = img.alt.trim();
  return img.title || (/\.\w{3,4}$/.test(alt) ? "" : alt);
};

export function numberFigures() {
  const root = document.querySelector<HTMLElement>("[data-prose]");
  if (!root || root.hasAttribute("data-figs")) return;
  root.setAttribute("data-figs", "");

  const items = [...root.querySelectorAll<HTMLElement>(`figure, img, ${WIDGETS}`)].filter((el) => {
    if (el.closest("[data-fig=none]")) return false;
    if (el instanceof HTMLImageElement) return !el.closest(`figure, a, button, [data-no-zoom], ${WIDGETS}`);
    return !el.parentElement?.closest(`figure, ${WIDGETS}`); // solo la de fuera si hay anidadas
  });

  items.forEach((el, i) => {
    const n = `fig. ${i + 1}`;
    let cap: HTMLElement;
    let text = "";
    if (el instanceof HTMLImageElement) {
      // ![](x.png) llega como <p><img></p>: se sustituye el párrafo entero
      const p = el.parentElement;
      const host = p?.tagName === "P" && p.children.length === 1 && !p.textContent!.trim() ? p : el;
      const fig = document.createElement("figure");
      fig.className = "fig-img";
      host.replaceWith(fig);
      fig.append(el);
      cap = fig.appendChild(document.createElement("figcaption"));
      text = captionOf(el);
    } else if (el.querySelector("[data-fig-slot]")) {
      el.querySelector("[data-fig-slot]")!.textContent = n;
      el.dataset.figNum = n;
      return;
    } else {
      const inner = el.querySelector(":scope > figcaption");
      text = inner?.textContent?.trim() || (el.querySelector("strong") ?? el.querySelector("header"))?.textContent?.trim() || "";
      inner?.remove();
      cap = document.createElement("p");
      cap.className = "fig-cap";
      el.after(cap);
    }
    if (text) cap.textContent = text;
    const num = Object.assign(document.createElement("i"), { className: "fig-num", textContent: n });
    cap.prepend(num, cap.textContent!.trim() ? " - " : "");
    el.dataset.figNum = n;
  });
}
