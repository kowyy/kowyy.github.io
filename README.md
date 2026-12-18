# kowyy.github.io

Portfolio de Adam Kowalczyk: una habitación en pixel art como portada, proyectos documentados y apuntes.
Hecho con [Astro](https://astro.build) y publicado en GitHub Pages.

## Comandos

```sh
npm install        # una vez
npm run dev        # http://localhost:4321 (enseña también los borradores)
npm run build      # genera dist/
npm run preview    # sirve dist/
```

Al hacer push a `main`, `.github/workflows/pages-deploy.yml` compila y publica.

## Dónde va cada cosa

| Qué | Dónde |
|---|---|
| Proyectos | `src/content/projects/<slug>.md` o `.mdx` |
| Apuntes y papers | `src/content/notes/<slug>.md` o `.mdx` |
| Imágenes de los textos | `public/img/` |
| Habitación (dibujo y animación) | `src/room/render.ts` |
| Zonas clicables de la habitación | `src/room/scene.ts` |
| Sprites propios | `public/sprites/` (ver su `README.md`) |
| Componentes interactivos | `src/components/` (`ArchGraph`, `SyncSim`) |

### Un proyecto nuevo

```yaml
---
title: "Nombre"
description: "Una frase."
date: 2026-12-18
area: "Sistemas"            # filtro de área
stack: ["C++", "Qt 6"]      # filtro de tecnología
tags: ["paralelismo"]
status: "terminado"         # terminado | en curso | pausado
featured: false             # sale primero y en la portada
repo: "https://github.com/..."   # opcional
draft: false                # true = solo se ve con npm run dev
---
```

Para meter un grafo de arquitectura o una demo, usa `.mdx` e importa el componente, como en
`src/content/projects/journey.mdx`.

### Unos apuntes

```yaml
---
title: "Sistemas Operativos: planificación"
date: 2026-12-18
kind: apuntes        # apuntes | paper | nota
subject: "Sistemas Operativos"   # agrupa en la estantería
---
```

Fórmulas con `$...$` y `$$...$$` (KaTeX). Se puede escribir desde Obsidian abriendo `src/content` como vault
(no la raíz: indexaría los cientos de `.md` de `node_modules`). Puedes ordenar los apuntes en carpetas: la URL
sale solo del nombre del archivo (`notes/so/Planificación - Tema 1.md` → `/apuntes/planificacion-tema-1`), así
que dos archivos no pueden llamarse igual. Funcionan `[[nota]]`, `[[nota|texto]]`, `[[proyectos/slug]]` y
`![[imagen.png]]`. La imagen va en `public/img/`, fuera del vault, así que Obsidian no la previsualiza. Los
callouts y los embeds de notas no se transforman.

## La habitación

- La hora del día es la real del visitante. Para probar, usa `/?hora=22` o `/?lluvia`.
- Respeta `prefers-reduced-motion`: sin animaciones ni transición pixelada.
- Sin JavaScript se ve `public/img/room-static.png` y los objetos siguen siendo enlaces.
