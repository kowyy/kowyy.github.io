// Soporte mínimo de la sintaxis de Obsidian:
//   [[slug]]            → enlace a /apuntes/slug
//   [[slug|texto]]      → enlace con texto
//   [[proyectos/slug]]  → enlace a /proyectos/slug
//   ![[imagen.png]]     → <img src="/img/imagen.png">  (guarda la imagen en public/img/)
// Lo demás (callouts, embeds de notas, bloques ^id) no se transforma.
import { visit } from "unist-util-visit";
import { slug } from "../lib/slug.mjs";

const RE = /(!?)\[\[([^\]|#]+)(?:#[^\]|]*)?(?:\|([^\]]+))?\]\]/g;
export default function remarkObsidian() {
  return (tree, file) => {
    const english = /(?:^|\/)content\/(?:notes|projects)\/en\//.test(file.path?.replaceAll("\\", "/"));
    const projects = english ? "/en/projects" : "/proyectos";
    const notes = english ? "/en/notes" : "/apuntes";
    visit(tree, "text", (node, index, parent) => {
      if (!parent || index == null || !node.value.includes("[[")) return;
      const out = [];
      let last = 0;
      for (const m of node.value.matchAll(RE)) {
        if (m.index > last) out.push({ type: "text", value: node.value.slice(last, m.index) });
        const [, bang, target, label] = m;
        if (bang) {
          const file = target.trim();
          out.push({ type: "image", url: `/img/${encodeURI(file)}`, alt: label ?? file });
        } else {
          // Obsidian resuelve por nombre de archivo: nos quedamos con la última parte de la ruta
          const parts = target.trim().split("/");
          const name = slug(parts.at(-1));
          const base = /^(projects|proyectos)$/i.test(parts[0]) ? projects : notes;
          const url = `${base}/${name}`;
          out.push({ type: "link", url, children: [{ type: "text", value: label ?? target.trim() }] });
        }
        last = m.index + m[0].length;
      }
      if (!out.length) return;
      if (last < node.value.length) out.push({ type: "text", value: node.value.slice(last) });
      parent.children.splice(index, 1, ...out);
      return index + out.length;
    });
  };
}
