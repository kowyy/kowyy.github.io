# Sprites de la habitación

Ahora mismo la habitación se dibuja en código (`src/room/render.ts`). Para cambiar un objeto por tu propio pixel art:

1. Dibuja el PNG a **1×** (un píxel del archivo = un píxel de la escena de 320 × 180), con fondo transparente.
2. Guárdalo aquí con el nombre de la tabla.
3. Añade el nombre (sin `.png`) a `manifest.json`: `{ "sprites": ["player", "cat"] }`.

No hay que tocar código. Si un sprite no está en el manifiesto, se dibuja el placeholder.

Las animaciones van en **tiras horizontales**: todos los fotogramas en una fila, del mismo ancho.

| Nombre | Se dibuja en (x, y) | Tamaño de un fotograma | Fotogramas · fps | Qué es |
|---|---|---|---|---|
| `background` | 0, 0 | 320 × 180 | 1 | Pared y suelo (todo lo que no se mueve) |
| `window` | 10, 14 | ~92 × 70 | 1 | Ventana y cortinas (tapa el paisaje animado de montañas y bosque: deja el cristal transparente si quieres verlo) |
| `shelf` | 100, 24 | 52 × 104 | 1 | Estantería → Apuntes |
| `clock` | 159, 17 | 15 × 15 | 1 | Reloj (sustituye también las agujas) |
| `board` | 186, 10 | 76 × 40 | 1 | Pizarra → Sobre mí |
| `door` | 278, 44 | 36 × 84 | 1 | Puerta → Contacto |
| `rug` | 36, 145 | 120 × 24 | 1 | Alfombra |
| `plant` | 152, 94 | 18 × 34 | 2 · 2 fps | Planta |
| `desk` | 172, 98 | 102 × 30 | 1 | Mesa |
| `lamp` | 176, 76 | 18 × 22 | 1 | Lámpara |
| `monitor` | 194, 60 | 46 × 40 | 1 | Monitor y teclado → Proyectos |
| `mug` | 186, 86 | 8 × 12 | 1 | Taza (a la izquierda del monitor) |
| `pets` | 6, 124 | 94 × 14 | 1 | Rincón de los gatos: dos camas, ovillo y boles de comida y agua |
| `chair` | 236, 82 | 24 × 44 | 1 | Silla |
| `player` | 222, 66 | 36 × 60 | 2 · 6 fps | Tú, tecleando |
| `player-look` | 222, 66 | 36 × 60 | 2 · 6 fps | Tú, girado saludando (al pasar el ratón por un objeto) |
| `cat` | 66, 136 | 30 × 24 | 2 · 2 fps | Gato dormido |
| `cat-awake` | 66, 136 | 30 × 24 | 2 · 2 fps | Gato despierto (al pulsarlo) |
| `cat2` | 98, 136 | 30 × 24 | 2 · 2 fps | Gato gris, tumbado como un pan (sus ojos se dibujan aparte y siguen al ratón: si pones el sprite, se dibuja sin ellos) |
| `cat2-awake` | 98, 136 | 30 × 24 | 2 · 2 fps | Gato gris ronroneando (al pulsarlo) |

La luz (día, atardecer y noche) se aplica encima de todo, así que dibuja los sprites con la luz del día.
Las zonas clicables están en `src/room/scene.ts` (objetos en `hotspots`, gatos en `cats`): si mueves un objeto, mueve también su rectángulo.

Paleta de los placeholders, por si quieres mantenerla: `src/room/render.ts`, objeto `P`.
