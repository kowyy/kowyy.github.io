# kowyy.github.io

Portfolio de Adam Kowalczyk: una casa en pixel art que se baja en ascensor como portada, proyectos documentados y apuntes.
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
| Proyectos | `src/content/projects/<idioma>/<slug>.md` o `.mdx` |
| Apuntes y papers | `src/content/notes/<idioma>/<slug>.md` o `.mdx` |
| Imágenes de los textos | `public/img/` |
| Portada (texto y ascensor) | `src/views/HomeSection.astro` |
| Plantas de la casa (dibujo y reparto) | `src/house/` |
| Habitación de la portada anterior, sin uso (dibujo y animación) | `src/room/render.ts` |
| Zonas clicables de la habitación | `src/room/scene.ts` |
| Sprites propios | `public/sprites/` (ver su `README.md`) |
| Componentes interactivos | `src/components/` |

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

Usa el mismo nombre de archivo en `es/` y `en/` para enlazar las traducciones. Si falta una, se muestra la versión disponible con un aviso. Las vistas están en `src/views/` y las rutas y los textos comunes en `src/i18n.ts`. El RSS está en `/rss.xml` y `/en/rss.xml`.

### Unos apuntes

```yaml
---
title: "Sistemas Operativos: planificación"
date: 2026-12-18
kind: apuntes        # apuntes | paper | nota
subject: "Sistemas Operativos"   # agrupa en la estantería
---
```

`plate: lcd` (opcional) abre el apunte con una lámina y la enseña en la portada. Los proyectos también admiten
`plate` (sale en la portada y al abrir el proyecto) y `summary`, una o dos frases con lo que hace y lo que conseguiste. Las láminas están en
`src/components/plates/`; para añadir una, sigue los pasos de su `index.ts`. Sin lámina, el apunte sale como una línea más.

Fórmulas con `$...$` y `$$...$$` (KaTeX). Se puede escribir desde Obsidian abriendo `src/content` como vault
(no la raíz: indexaría los cientos de `.md` de `node_modules`). Puedes ordenar los apuntes en carpetas: la URL
sale solo del nombre del archivo (`notes/es/so/Planificación - Tema 1.md` → `/apuntes/planificacion-tema-1`), así
que los nombres deben ser únicos por idioma y colección. Funcionan `[[nota]]`, `[[nota|texto]]`, `[[proyectos/slug]]` y
`![[imagen.png]]`. La imagen va en `public/img/`, fuera del vault, así que Obsidian no la previsualiza. Los
callouts y los embeds de notas no se transforman.

## La habitación (portada anterior, `src/views/Home.astro`)

- La hora del día es la real del visitante. Para probar, usa `/?hora=22` o `/?lluvia`.
- Respeta `prefers-reduced-motion`: sin animaciones ni transición pixelada.
- Sin JavaScript se ve `public/img/room-static.png` y los objetos siguen siendo enlaces.
