# Figuras interactivas para apuntes

Usa archivos MDX en `src/content/notes/es/` o `src/content/notes/en/`. Con `draft: true`, la entrada se ve en desarrollo con `npm run dev` y queda fuera de producción. El ejemplo completo está en `src/content/notes/es/pantallas.mdx`.

## Ejemplo para pegar después de la cabecera MDX

```mdx
import Flow from "../../../components/lab/Flow.astro";
import Graph from "../../../components/lab/Graph.astro";
import Plot from "../../../components/lab/Plot.astro";

<Flow title="Búsqueda en anchura" caption="Selecciona una fase." steps={[
  {label:"Inicio",detail:"Marca el origen y añádelo a la cola."},
  {label:"Visita",detail:"Extrae el primero y examina sus vecinos."},
  {label:"Expansión",detail:"Marca y encola los vecinos nuevos. Repite la visita mientras quede cola."}
]} />

<Graph title="Vecinos" caption="Elige un vértice para resaltar sus aristas." nodes={[
  {label:"A",x:50,y:15,detail:"A conecta con B y C."},
  {label:"B",x:20,y:80,detail:"B conecta con A."},
  {label:"C",x:80,y:80,detail:"C conecta con A."}
]} edges={[[0,1],[0,2]]} />

<Plot title="Área de un cuadrado" caption="Duplica el lado y observa el área."
  xLabel="Lado" yLabel="Área" min={0} max={20} value={4} fn={x => x*x} />
```

- **Flow** recorre una secuencia lineal. Usa al menos dos etapas breves. Para inglés, pasa `play="Play" pause="Pause"`.
- **Graph** dibuja relaciones sin dirección. Las posiciones son porcentajes del lienzo. Los pares de índices empiezan en cero. Deja espacio para los botones, por ejemplo tres columnas en 16, 50 y 84.
- **Plot** evalúa la función en el servidor para cada entero entre los límites incluidos. Usa un intervalo pequeño, con máximo mayor que mínimo y valores finitos. El valor inicial debe pertenecer al intervalo.
- **Figure** aporta título, zona de dibujo y pie. **Slider** genera un control numérico con la lectura sincronizada. Ambos heredan los colores del portfolio.

## Simulaciones propias

Crea un componente Astro junto a los ejemplos de la materia. Usa un contenedor por instancia y limita las consultas a sus descendientes. Así se puede repetir la misma simulación en una página.

```astro
---
import Figure from "../lab/Figure.astro";
import Slider from "../lab/Slider.astro";
---
<circle-demo style="display:block">
  <Figure title="Radio" caption="Mueve el control para cambiar el radio.">
    <svg viewBox="0 0 200 100" role="img" aria-label="Círculo de radio variable">
      <circle cx="100" cy="50" r="20" fill="var(--accent-2)" />
    </svg>
    <div slot="controls" class="controls">
      <Slider label="Radio" name="radius" min={1} max={48} value={20}/>
    </div>
  </Figure>
</circle-demo>
<script>
  for (const demo of document.querySelectorAll("circle-demo")) {
    const radius = demo.querySelector("input")!;
    radius.oninput = () => demo.querySelector("circle")!.setAttribute("r", radius.value);
  }
</script>
```

Usa controles nativos, texto que explique el resultado y SVG con viewBox. Respeta las preferencias de movimiento reducido y ofrece pausa o avance manual cuando haya reproducción. Comprueba la figura a 375 px y en ambos temas. Las simulaciones de píxeles, zonas de luz y barrido se encuentran en `../screens/`.
