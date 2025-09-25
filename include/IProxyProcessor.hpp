#pragma once
#include <string>
#include <boost/beast/http.hpp>

namespace beast = boost::beast;
namespace http  = beast::http;

// Contexto mínimo que ve un processor/strategy
struct RequestCtx {
  std::string host;                         // host objetivo
  http::request<http::string_body> req;     // request del cliente
};

// Resultado del processor
struct ProcResult {
  bool handled = false;                     // true => host responde con 'res'
  http::response<http::string_body> res;
};

// Interfaz de plugin
class IProxyProcessor {
public:
  virtual ~IProxyProcessor() = default;
  virtual const char* name() const = 0;                 // nombre humano (ej. "youtube-mitm")
  virtual bool matches(const RequestCtx& ctx) const = 0;
  virtual ProcResult handle(const RequestCtx& ctx) = 0;
};

// API C para fábrica y compatibilidad de ABI
extern "C" {
  IProxyProcessor* create_processor();                  // requerido
  const char* processor_id();                           // p.ej. "youtube-mitm@v1" (recomendado)
  int processor_abi_version();                          // p.ej. 1 (requerido)
  const char* processor_match_hint();                   // p.ej. "youtube.com" (recomendado para UI/admin)
}
