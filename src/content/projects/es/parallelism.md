---
title: "Paralelismo"
description: "Cómo pasé de un trazador de rayos secuencial en C++ a una versión paralela con Intel TBB."
date: 2025-12-18
area: "Sistemas"
stack: ["C++", "Intel TBB"]
tags: ["paralelismo", "rendimiento", "trazado de rayos", "uni"]
---


Este es un renderizador de trazado de rayos 3D completo, implementado en C++, que demuestra la optimización del rendimiento mediante la paralelización. El proyecto muestra la evolución desde la ejecución secuencial hasta el procesamiento en paralelo con Intel Threading Building Blocks (TBB), y pone de relieve las mejoras de rendimiento que se pueden conseguir con unos patrones de diseño paralelo adecuados.

Con este proyecto quería aprender sobre hilos, optimización y rendimiento.

## Arquitectura

### Tres implementaciones

**1. AOS (Array of Structures): `aos/`**

Implementación secuencial que sirve como referencia para comparar el rendimiento. Esta variante almacena los píxeles RGB completos juntos en memoria. Usa un bucle de renderizado de un solo hilo y proporciona el punto de referencia para medir el rendimiento secuencial.

**2. SOA (Structure of Arrays): `soa/`**

Implementación secuencial con una disposición de memoria alternativa. En lugar de almacenar los valores RGB juntos, esta variante separa los canales R, G y B en arrays independientes. Esta organización ofrece mejores patrones de acceso a memoria que podrían beneficiarse de la vectorización, aunque la implementación sigue siendo secuencial. Sirve como referencia para comparar distintas disposiciones de memoria.

**3. PAR (paralela con TBB): `par/`**

Implementación paralela con Intel TBB, que demuestra varias estrategias de paralelización. La implementación admite tres tipos de partitioner: `auto_partitioner` para un reparto dinámico de la carga, `static_partitioner` para una distribución fija del trabajo y `simple_partitioner` para una subdivisión básica. Se pueden configurar varios parámetros de ejecución en paralelo, entre ellos el número de hilos (para controlar la concurrencia de hardware), el tamaño de grano (que determina la granularidad de los bloques de trabajo) y la elección del partitioner.

### Biblioteca común (`common/`)

Las tres implementaciones comparten estos bloques fundamentales:

1. Matemática vectorial (`vector.hpp/cpp`) - Operaciones con vectores 3D
2. Rayo (`ray.hpp/cpp`) - Representación y manipulación de rayos
3. Materiales (`material.hpp/cpp`) - Propiedades e interacciones de las superficies
4. Objetos (`object.hpp/cpp`) - Primitivas geométricas
5. Escena (`scene.hpp/cpp`) - Gestión de objetos y materiales
6. Cámara (`camera.hpp/cpp`) - Vista y generación de rayos
7. Color (`color.hpp/cpp`) - Gestión de RGB con corrección gamma

## Implementación paralela

### Generadores de números aleatorios locales a cada hilo

```cpp
struct RenderJob {
    // Thread-safe RNG initialization
    tbb::enumerable_thread_specific<std::mt19937_64> ray_rngs;
    tbb::enumerable_thread_specific<std::mt19937_64> material_rngs;

    void init_rngs() {
        // Pre-generated seeds for reproducibility
        std::vector<std::uint64_t> ray_seeds;
        std::vector<std::uint64_t> material_seeds;

        ray_rngs = tbb::enumerable_thread_specific<std::mt19937_64>([this] {
            static std::atomic<size_t> counter{0};
            size_t idx = counter++ % this->ray_seeds.size();
            return std::mt19937_64{this->ray_seeds[idx]};
        });
    }
};
```

La clave aquí es que cada hilo obtiene su propia instancia de RNG, lo que evita la sobrecarga de sincronización y, a la vez, mantiene resultados deterministas gracias a los generadores sembrados de antemano. Esto es especialmente importante en trazado de rayos, donde se necesitan muchísimos números aleatorios pero también se quieren resultados reproducibles.

### Tarea de renderizado paralelo

```cpp
class RenderTask {
    void operator()(tbb::blocked_range<int> const& r) const {
        // Access thread-local RNGs without locks
        ThreadLocalRNGs local_rngs{
            &job->ray_rngs.local(),
            &job->material_rngs.local()
        };

        // Process assigned scanlines
        for (int j = r.begin(); j != r.end(); ++j) {
            for (int i = 0; i < image_width; ++i) {
                // Render pixel with thread-local state
                render_pixel(i, j, local_rngs);
            }
        }
    }
};
```

El functor de la tarea opera sobre un rango de líneas de escaneo, y cada hilo procesa filas completas. Así se mantiene la localidad de caché, ya que los píxeles de una misma fila tienden a acceder a datos de escena similares.

#### Paralelismo configurable

```cpp
void render_loop(RenderJob& job) {
    // Optional thread count limitation
    std::unique_ptr<tbb::global_control> global_limit;
    if (job.cfg.get_num_threads() > 0) {
        global_limit = std::make_unique<tbb::global_control>(
            tbb::global_control::max_allowed_parallelism,
            static_cast<size_t>(job.cfg.get_num_threads())
        );
    }

    // Configurable grain size and partitioner
    int grain = job.cfg.get_grain_size();
    tbb::blocked_range<int> range(0, height, static_cast<size_t>(grain));

    std::string partitioner = job.cfg.get_partitioner();
    if (partitioner == "static") {
        tbb::parallel_for(range, task, tbb::static_partitioner());
    } else if (partitioner == "simple") {
        tbb::parallel_for(range, task, tbb::simple_partitioner());
    } else {
        tbb::parallel_for(range, task, tbb::auto_partitioner());
    }
}
```

La configuración en tiempo de ejecución permite experimentar con distintas estrategias de paralelización sin tener que recompilar. Resulta muy útil para probar la aplicación.

### Sistema de configuración

La implementación paralela amplía el formato de configuración con parámetros específicos de TBB:

```
# Traditional parameters
image_width: 1920
samples_per_pixel: 20
max_depth: 5

# TBB-specific parameters
num_threads: 16        # -1 for automatic (all cores)
grain_size: 50         # Rows per task chunk
partitioner: auto      # auto, static, or simple
```

Explicación de las opciones de configuración:

num_threads: Si se establece en -1, se usa la detección automática (todos los hilos de hardware). Los valores mayores que 0 permiten indicar un número exacto de hilos, lo cual es útil para experimentos controlados.

grain_size: Los valores pequeños dan un mejor reparto de la carga, pero con más sobrecarga. Los valores grandes reducen la sobrecarga, pero pueden provocar un desequilibrio de carga.

partitioner: La opción `auto` usa el reparto de carga adaptativo de TBB y, en general, es la recomendada. El partitioner `static` ofrece una distribución fija e igualitaria, que es predecible pero menos flexible. El partitioner `simple` ofrece una subdivisión recursiva básica con una sobrecarga mínima.

## Algoritmo de trazado de rayos

El algoritmo de renderizado central es el mismo en todas las implementaciones:

```cpp
color ray_color(ray const& r, scene const& scn, int depth, RNG& rng) {
    if (depth <= 0) return color{0,0,0};

    if (scn.hit(r, t_min, t_max, rec)) {
        if (rec.mat_ptr->scatter(r, rec, scattered, rng)) {
            return attenuation * ray_color(scattered, scn, depth-1, rng);
        }
        return color{0,0,0};
    }

    // Background gradient
    return lerp(background_light, background_dark, t);
}
```

### Etapas del renderizado

El proceso de renderizado sigue estas etapas:

Para cada píxel (i, j), que se paraleliza en la implementación PAR, el renderizador genera `samples_per_pixel` rayos con un jitter aleatorio. Cada rayo se lanza a través de la escena y el algoritmo traza recursivamente los rebotes hasta `max_depth`. Por último, acumula los colores y calcula su media.

La intersección rayo-objeto se realiza de forma secuencial para cada rayo. El algoritmo comprueba el rayo contra todos los objetos de la escena y encuentra el impacto más cercano dentro del rango [t_min, t_max].

La dispersión del material también se realiza de forma secuencial para cada rayo. Los materiales mate producen direcciones difusas aleatorias, los materiales metálicos reflejan con difusión opcional y los materiales refractivos refractan o reflejan según la ley de Snell.

La etapa de salida usa escrituras seguras entre hilos en la implementación PAR. El renderizador aplica la corrección gamma, convierte a RGB de 8 bits y escribe directamente en el búfer de la imagen sin necesidad de ninguna sincronización.

## Evaluación del rendimiento

### Métricas

Con `perf stat`, el análisis captura varias métricas importantes. El tiempo de ejecución mide la duración real (wall-clock), mientras que los ciclos de CPU cuentan el total de ciclos de procesador usados. Las instrucciones registran el total de instrucciones ejecutadas. El consumo de energía se mide mediante `power/energy-pkg/` para la energía del paquete de la CPU y `power/energy-ram/` para la energía de la DRAM. El IPC (instrucciones por ciclo) se calcula a partir de la razón instrucciones/ciclos.

### Resultados esperados

Las implementaciones secuenciales (AOS/SOA) proporcionan el tiempo de ejecución de referencia, con uso de un solo núcleo y menor energía total, aunque con mayor energía por unidad de tiempo.

Las implementaciones paralelas (PAR) deberían mostrar una aceleración casi lineal hasta el número de hilos, con uso de varios núcleos. El consumo total de energía es mayor, pero la energía por fotograma baja de forma significativa. La eficiencia varía según el partitioner y el tamaño de grano que elijas.
