---
title: "Ejemplo: cómo se ven unos apuntes"
description: "Plantilla para ver fórmulas, código, tablas y enlaces de Obsidian. Es un borrador: no se publica."
date: 2026-12-18
kind: apuntes
subject: "Plantillas"
tags: [ejemplo]
draft: true
---

Este archivo es solo para ver el formato. Bórralo o cámbialo cuando escribas los primeros apuntes de verdad.

## Fórmulas

En línea: la complejidad de ordenar por comparación es $\Omega(n \log n)$.

En bloque:

$$
T(n) = 2\,T\!\left(\frac{n}{2}\right) + \Theta(n) \;\Longrightarrow\; T(n) = \Theta(n \log n)
$$

## Código

```c
ssize_t n = read(fd, buf, sizeof buf);
if (n < 0) { perror("read"); return -1; }
```

## Tabla

| Planificador | Expropiativo | Inanición |
|---|---|---|
| FCFS | No | No |
| SJF | No | Sí |
| Round Robin | Sí | No |

## Enlaces al estilo Obsidian

Un enlace a otra nota: [[ejemplo-apuntes|esta misma nota]]. A un proyecto: [[proyectos/journey|Journey]].

> Las imágenes con `![[imagen.png]]` se buscan en `public/img/`.
