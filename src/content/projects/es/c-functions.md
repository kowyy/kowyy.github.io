---
title: "Funciones de C, llamadas al sistema"
description: "Una calculadora con historial y una herramienta para medir el uso de disco, hechas en C con llamadas al sistema POSIX."
date: 2026-03-08
area: "Sistemas"
stack: ["C", "POSIX"]
tags: ["sistemas operativos", "linux", "uni"]
repo: "https://github.com/100525023/ssoo_p1"
---


[Repositorio](https://github.com/100525023/ssoo_p1)

## Resumen

Este proyecto implementa dos utilidades de línea de comandos usando únicamente llamadas al sistema POSIX de bajo nivel, sin funciones de la biblioteca estándar de C para la E/S ni para la manipulación de cadenas. El objetivo es interactuar directamente con el kernel y entender qué ocurre realmente entre un programa en C y el sistema operativo.

La restricción estricta de excluir `stdio.h` obliga a replantearse todo lo que normalmente se da por hecho. Sin `printf`, sin `scanf`, sin `strlen`. Cada operación hay que construirla desde cero o hacerla mediante descriptores de archivo de bajo nivel.

### Desglose de los programas

- **mycalc.c**: Una calculadora básica de enteros con registro de operaciones y consulta del historial
- **mydu.c**: Una utilidad recursiva de uso de disco que guarda los resultados en un archivo binario

## mycalc: una calculadora sin stdio

La calculadora tiene dos modos: **Interactivo** (realizar una operación aritmética) e **Historial** (recuperar una operación pasada del registro por número de línea).

### Utilidades propias para cadenas

Como `string.h` y `stdio.h` quedan descartadas, lo primero que hay que construir es un pequeño conjunto de funciones auxiliares que sustituyan lo que la biblioteca estándar suele resolver sin que nos demos cuenta.

```c
/* counts how long a string is, since we can't use strlen */
int my_strlen(const char *str) {
    int len = 0;
    while (str[len] != '\0') {
        len++;
    }
    return len;
}
```

Parece sencillo, pero se acumula rápido. Cada llamada a `write` necesita una longitud, así que `my_strlen` se invoca constantemente a lo largo del programa.

Las más interesantes son `my_atoi` y `my_itoa`. Convertir una cadena en un entero es directo, pero convertir un entero de vuelta en una cadena imprimible es más complicado de lo que parece:

```c
void my_itoa(int val, char *buf) {
    int          i = 0;
    unsigned int uval;

    if (val < 0) {
        buf[i++] = '-';
        uval = (unsigned int)(-val);
    } else {
        uval = (unsigned int)val;
    }

    int start = i;
    do {
        buf[i++] = (char)((uval % 10) + '0');
        uval /= 10;
    } while (uval);

    buf[i] = '\0';

    int end = i - 1;
    while (start < end) {
        char tmp   = buf[start];
        buf[start] = buf[end];
        buf[end]   = tmp;
        start++;
        end--;
    }
}
```

El problema clave: extraer los dígitos con `% 10` da primero el dígito menos significativo. Por eso la cadena se construye al revés y después se le da la vuelta. El índice `start` salta el signo `-` si lo hay, de modo que la inversión solo afecta a la parte de los dígitos.

### Validación de entrada

Antes de cualquier operación aritmética, se valida cada entrada. Un número válido es o bien solo dígitos, o bien un `-` seguido solo de dígitos:

```c
int is_valid_number(const char *str) {
    if (str == (void *)0 || *str == '\0') return 0;
    if (*str == '-') str++;
    return is_all_digits(str);
}
```

Un `-` solitario sin nada detrás, una cadena vacía o cualquier cadena que contenga letras devuelven 0. El operador se valida por separado: debe ser exactamente un carácter y ser uno de `+`, `-`, `x`, `/`.

La división entre cero se detecta de forma explícita antes de ejecutar la operación:

```c
else if (op == '/') {
    if (num2 == 0) {
        print_stderr("Error: Division by zero\n");
        return -1;
    }
    result = num1 / num2;
}
```

### Registro con llamadas al sistema

Cada operación correcta se añade a `mycalc.log`. La línea de salida se construye una sola vez en un búfer y luego se reutiliza tanto para la salida estándar como para el archivo de registro, sin formatear dos veces:

```c
char output_buffer[MAX_OUTPUT_LEN];
concat_output(output_buffer, num1_str, op_str, num2_str, res_str);

print_stdout(output_buffer);

int fd = open(log_file, O_WRONLY | O_CREAT | O_APPEND, 0644);
if (fd == -1) {
    print_stderr("Error: Could not open log file\n");
    return -1;
}

ssize_t to_write = (ssize_t)my_strlen(output_buffer);
if (write(fd, output_buffer, (size_t)to_write) != to_write) {
    print_stderr("Error: Could not write to log file\n");
    close(fd);
    return -1;
}

close(fd);
```

`O_WRONLY | O_CREAT | O_APPEND` hace exactamente lo que dice: abre para escritura, crea el archivo si no existe y nunca sobrescribe el contenido existente. El modo `0644` significa que el propietario puede leer y escribir, y el resto solo puede leer.

Fíjate en la verificación de la escritura: comprobamos que `write` realmente escribió el número de bytes que le pedimos. Con el disco lleno o una tubería rota, `write` puede devolver un recuento parcial en lugar de fallar directamente. La mayoría de los principiantes se salta esta comprobación.

### Modo historial: búsqueda de línea byte a byte

La opción `-b` recibe un número de línea e imprime esa entrada del registro. Como no hay `fgets` ni lectura orientada a líneas, la implementación recorre el archivo byte a byte contando saltos de línea:

```c
while (read(fd, buf, 1) == 1) {
    if (current_line == target_line) {
        if (out_len >= MAX_OUTPUT_LEN) {
            print_stderr("Error: Log line too long\n");
            close(fd);
            return -1;
        }
        line_found         = 1;
        out_buf[out_len++] = buf[0];
        if (buf[0] == '\n') break;
    } else {
        if (buf[0] == '\n') current_line++;
    }
}
```

Mientras estamos en una línea que no es la buscada, simplemente contamos saltos de línea y seguimos. Al llegar a la línea objetivo, empezamos a copiar bytes en `out_buf` hasta encontrar un salto de línea o quedarnos sin espacio. Si la línea objetivo nunca aparece, `line_found` se queda en 0 y se informa de un error.

## mydu: uso de disco recursivo

`mydu` replica el comportamiento del comando estándar `du`: recorre un árbol de directorios de forma recursiva e imprime el tamaño acumulado de cada directorio en kilobytes. Además guarda cada resultado en un archivo binario para poder consultar el historial.

### Recorrido recursivo

El núcleo del programa es `calculate_directory_size`, que se llama a sí misma de forma recursiva sobre cada subdirectorio que encuentra:

```c
long calculate_directory_size(const char *current_path, int bin_fd) {
    DIR           *dir;
    struct dirent *entry;
    struct stat    statbuf;
    long           total_size = 0;
    char           next_path[4096];

    if (lstat(current_path, &statbuf) == -1) {
        fprintf(stderr, "Error: cannot stat '%s'\n", current_path);
        return 0;
    }

    total_size += statbuf.st_blocks / 2;

    dir = opendir(current_path);
    if (!dir) {
        fprintf(stderr, "Error: cannot open directory '%s'\n", current_path);
        return total_size;
    }

    while ((entry = readdir(dir)) != NULL) {
        if (strcmp(entry->d_name, ".") == 0 || strcmp(entry->d_name, "..") == 0) {
            continue;
        }
        // ...
    }
```

Hay dos cosas a las que prestar atención. Primero, se usa `lstat` en lugar de `stat`. La diferencia importa: `stat` sigue los enlaces simbólicos y `lstat` no. Si un enlace simbólico apunta a un directorio, `stat` entraría recursivamente en él (potencialmente para siempre), mientras que `lstat` lo trata correctamente como un archivo con su propio tamaño.

Segundo, `.` y `..` aparecen siempre en el listado de cualquier directorio. Olvidarse de saltarlos provoca una recursión infinita.

### Cálculo del tamaño en disco

```c
total_size += statbuf.st_blocks / 2;
```

POSIX mide `st_blocks` en unidades de 512 bytes. Dividir entre 2 lo convierte a kilobytes. Así es como lo hace el `du` real: cuenta los bloques asignados, no el tamaño lógico del archivo. Por eso `du` a veces informa de un número mayor del que cabría esperar solo a partir de los tamaños de los archivos: los archivos dispersos, los metadatos del sistema de archivos y la alineación a bloques influyen.

Los tamaños de los subdirectorios se propagan hacia arriba a través de la recursión:

```c
if (S_ISDIR(statbuf.st_mode)) {
    total_size += calculate_directory_size(next_path, bin_fd);
} else {
    total_size += statbuf.st_blocks / 2;
}
```

La salida se produce después de que vuelva la recursión, así que los subdirectorios siempre se imprimen antes que su directorio padre, igual que en el `du` real.

### Persistencia binaria

Los resultados se almacenan en un archivo binario usando una estructura de tamaño fijo:

```c
typedef struct {
    long size;
    char path[4096];
} DirHistoryRecord;
```

La escritura se hace con la llamada al sistema `write` directamente sobre la estructura:

```c
if (bin_fd != -1) {
    DirHistoryRecord rec;
    rec.size = total_size;
    strncpy(rec.path, current_path, sizeof(rec.path) - 1);
    rec.path[sizeof(rec.path) - 1] = '\0';

    if (write(bin_fd, &rec, sizeof(rec)) != (ssize_t)sizeof(rec)) {
        fprintf(stderr, "Error: failed to write record to binary file\n");
    }
}
```

La lectura es simétrica: basta con leer con `read` bloques de tamaño fijo e imprimirlos:

```c
while ((bytes_read = read(fd, &rec, sizeof(DirHistoryRecord))) > 0) {
    if (bytes_read == (ssize_t)sizeof(DirHistoryRecord)) {
        printf("%ld\t%s\n", rec.size, rec.path);
    } else {
        fprintf(stderr, "Error: corrupt record in binary file\n");
        close(fd);
        return -1;
    }
}
```

Una lectura parcial significa que el archivo está corrupto: algo escribió menos de un registro completo. Esto se detecta de forma explícita. El archivo binario se abre con `O_APPEND`, de modo que los resultados de análisis anteriores nunca se sobrescriben, solo se acumulan.

### Seguridad de las rutas

Construir rutas por concatenación de cadenas es una de las fuentes más comunes de desbordamientos de búfer en C. Toda construcción de ruta pasa por `snprintf` con un límite de tamaño explícito:

```c
int written = snprintf(next_path, sizeof(next_path),
                       "%s/%s", current_path, entry->d_name);
if (written < 0 || (size_t)written >= sizeof(next_path)) {
    fprintf(stderr, "Error: path too long, skipping '%s/%s'\n",
            current_path, entry->d_name);
    continue;
}
```

Si la ruta construida superase los 4096 bytes, se omite la entrada y se sigue adelante en lugar de truncarla en silencio hasta convertirla en una ruta incorrecta.

## Ejecución

Compila ambos programas con:

```bash
gcc -Wall -Wextra -o mycalc mycalc.c
gcc -Wall -Wextra -o mydu mydu.c
```

Después, ejecútalos:

```bash
# Calculator
./mycalc 5 + 10
./mycalc -5 x 3
./mycalc -b 1

# Disk usage
./mydu .
./mydu /home
./mydu -b
```

Conviene mantener las opciones `-Wall -Wextra` durante el desarrollo. Cualquier variable sin usar o conversión implícita genera una advertencia, y las advertencias en código C de bajo nivel suelen señalar algo real.
