# strategy-proxy (forward proxy + MITM selectivo con plugins)

Proxy HTTP/HTTPS con soporte CONNECT (túnel) y **MITM selectivo** activado por:
- Hosts dados por línea de comandos (`--mitm-hosts`), y/o
- **Hints** de los plugins (lo que expone cada plugin con `processor_match_hint()`).

Los **plugins** se cargan dinámicamente desde `./plugins` (no recursivo) y pueden:
- Interceptar/manejar la request (devolver HTML propio, redirigir, lanzar acciones locales, etc.).
- O dejar pasar al upstream (passthrough).

Incluye:
- `yt_mitm`: lista de YouTube (búsqueda/tendencias), abre `mpv` al entrar a un video/short.
- `google_search`: redirige `google.*` a `https://lite.duckduckgo.com/lite/`.
- `admin_list`: página con el listado de plugins cargados.

---

## Requisitos

### Compilador y librerías
- g++ con C++20
- OpenSSL (dev)
- Boost (system + headers de beast)
- pthread, dl
- (Opcional) zlib

### Paquetes por distro

**Fedora (41/42):**
```bash
sudo dnf install -y gcc-c++ make openssl-devel boost-devel
```

**Arch Linux / EndeavourOS / Manjaro:**
```bash
sudo pacman -S --needed base-devel openssl boost
```

> *Nota:* `boost::beast` viene en el paquete `boost` (headers).

---

## Estructura del repo

```
include/                 # IProxyProcessor.hpp (API de plugins)
plugins/
  admin_list/admin_list.cpp
  google_search/google_search.cpp
  yt_mitm/yt_mitm.cpp
src/
  ProcessorManager.hpp/.cpp
  forward_proxy_mitm.cpp  # binario principal
gen-site-cert.sh          # (opcional) generador externo de hojas
Makefile
```

---

## Compilación

**Todo (host + plugins):**
```bash
make
```

**Limpiar:**
```bash
make clean
```

Se generan:
- Binario: `./forward_proxy_mitm`
- Plugins: `./plugins/libyt_mitm.so`, `./plugins/libadmin_list.so`, `./plugins/libgoogle_search.so`

---

## Ejecución (modos)

El proxy **siempre** escucha en `<bind_ip> <port>`:
```
./forward_proxy_mitm <bind_ip> <port> [opciones]
```

### 1) Passthrough (sin MITM)
TLS end-to-end, solo túnel CONNECT:
```bash
./forward_proxy_mitm 127.0.0.1 3128
```

### 2) MITM “capable” usando **script externo** de hojas
El MITM se hará **solo** para los hosts definidos por `--mitm-hosts` o que hagan match con los *hints* de plugins.

```bash
./forward_proxy_mitm 127.0.0.1 3128   --leaf-dir "$HOME/.local/share/mitm/leafs"   --gen-site-cert "$HOME/.local/share/mitm/gen-site-cert.sh"   --mitm-hosts "youtube.com,google.com"
```

> `gen-site-cert.sh` debe crear `leafs/<host>.crt` y `leafs/<host>.key` cuando se solicite un nuevo host.

### 3) MITM usando **CA interna** (par CA crt/key)
```bash
./forward_proxy_mitm 127.0.0.1 3128   --ca-crt "$HOME/.local/share/mitm/root/ca.crt"   --ca-key "$HOME/.local/share/mitm/root/ca.key"   --leaf-dir "$HOME/.local/share/mitm/leafs"   --mitm-hosts "youtube.com"
```

#### Crear rápida una CA local (ejemplo)
> ⚠️ **Solo para pruebas locales.** No uses esta CA fuera de laboratorio.

```bash
ROOT="$HOME/.local/share/mitm/root"
mkdir -p "$ROOT"
openssl genrsa -out "$ROOT/ca.key" 4096
openssl req -x509 -new -nodes -key "$ROOT/ca.key" -sha256 -days 3650   -subj "/CN=Local MITM CA" -out "$ROOT/ca.crt"
```

Luego ejecutás el proxy con `--ca-crt` y `--ca-key`.  
Para evitar alertas del navegador, **confiá** `ca.crt` en tu sistema/usuario.

---

## Configurar cliente (curl / navegador)

**curl (ejemplos):**
```bash
curl -x http://127.0.0.1:3128 https://example.com/
# o por variables de entorno:
export http_proxy=http://127.0.0.1:3128
export https_proxy=http://127.0.0.1:3128
curl https://example.com/
```

**Navegador:** configurá proxy HTTP/HTTPS a `127.0.0.1:3128`.  
Si usás MITM, **instalá la CA** de pruebas como confiable (Autoridad raíz).

---

## Plugins incluidos

### `admin_list`
- **Cómo verlo:** navegá (vía el proxy) a `http://localhost/` (o `http://127.0.0.1/`).
- Muestra una tabla con: nombre, archivo `.so` e *hint/patrón*.
- Depende de que el host inyecte la cabecera `X-Proxy-Processors` (ya lo hace).

### `google_search`
- **Qué hace:** para `google.*` devuelve `302` a `https://lite.duckduckgo.com/lite/?q=...`.

### `yt_mitm`
- **Qué hace:** intercepta GET a `*.youtube.com`, lista resultados (o tendencias) con:
  thumbnail, título, autor, duración y paginación.
- **Abrir video:** entrar a `/watch?v=<id>` o `/shorts/<id>` lanza `mpv` (calidad baja).
- **Buscar:** `/?ytmitm_q=linux&ytmitm_page=0`
- **Nota:** Se requiere `mpv` en el `PATH` del host donde corre el proxy.

---

## Escribir un plugin propio

1. Crear `plugins/mi_plugin/mi_plugin.cpp`.
2. Implementar la interfaz `IProxyProcessor`:

```cpp
class MiPlugin final : public IProxyProcessor {
public:
  const char* name() const override { return "mi-plugin"; }
  bool matches(const RequestCtx& ctx) const override {
    return /* tu condición */;
  }
  ProcResult handle(const RequestCtx& ctx) override {
    http::response<http::string_body> res{http::status::ok, 11};
    res.set(http::field::content_type, "text/plain; charset=utf-8");
    res.body() = "Hola desde mi-plugin";
    res.prepare_payload();
    return {true, std::move(res)};
  }
};

// C-ABI requerido:
extern "C" IProxyProcessor* create_processor() { return new MiPlugin(); }
extern "C" const char* processor_id() { return "mi-plugin@v1"; }
extern "C" int processor_abi_version() { return 1; }
extern "C" const char* processor_match_hint() { return "example.com"; }
```

3. Compilar a `.so` con `-shared -fPIC` y dejarlo en `./plugins/`.
4. Reiniciar el proxy (no hay hot-reload).

---

## Troubleshooting

- **`ABI mismatch` en consola:** tu plugin expone `processor_abi_version()` distinto a 1.
- **El `run` del Makefile falla con “unknown option”:** usá flags `--leaf-dir` y `--gen-site-cert`.
- **El navegador marca error de certificado en MITM:** faltó instalar/confiar la **CA**.
- **No aparece `admin_list`:** asegurate de navegar a `http://localhost/` **a través** del proxy.
- **`mpv` no se abre:** verificá que `mpv` esté en el `PATH` del usuario que corre el proxy.

---

## Comandos útiles rápidos

```bash
# Compilar todo
make

# Ejecutar (MITM con script de hojas + hosts comunes)
make run

# Passthrough
./forward_proxy_mitm 127.0.0.1 3128

# Limpiar
make clean
```












mkdir -p plugin

# libyt_mitm
g++ -std=c++20 -O2 -fPIC -shared -Iinclude \
  plugins/yt_mitm/yt_mitm.cpp \
  -o plugins/libyt_mitm.so \
  -lssl -lcrypto -lboost_system -pthread


# libadmin_list
g++ -std=c++20 -O2 -fPIC -shared -Iinclude \
  plugins/admin_list/admin_list.cpp \
  -o plugins/libadmin_list.so \
  -lboost_system -pthread

# google_search
g++ -std=c++20 -O2 -fPIC -shared -Iinclude \
  plugins/google_search/google_search.cpp \
  -o plugins/libgoogle_search.so

chmod +x plugins/google_search/google_fetch.py

# infobae_execpy

g++ -std=c++20 -O2 -fPIC -Iinclude \
  -shared plugins/infobae_execpy/infobae_execpy.cpp \
  -o plugins/libinfobae_execpy.so \
  -lssl -lcrypto -lboost_system -pthread -lz


# main

g++ -std=c++20 -O2 -Iinclude \
  src/ProcessorManager.cpp src/forward_proxy_mitm.cpp \
  -o forward_proxy_mitm \
  -lssl -lcrypto -lboost_system -lpthread -ldl


make plugin/libyt_mitm.so
make plugin/libadmin_list.so  


./forward_proxy_mitm 127.0.0.1 3128 "$HOME/.local/share/mitm/leafs" "$HOME/.local/share/mitm/gen-site-cert.sh"