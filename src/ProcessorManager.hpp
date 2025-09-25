#pragma once
#include "IProxyProcessor.hpp"
#include <string>
#include <vector>
#include <memory>

class ProcessorManager {
public:
  struct ProcInfo {
    std::string name;      // IProxyProcessor::name()
    std::string id;        // processor_id()
    int         abi;       // processor_abi_version()
    std::string file;      // nombre de archivo .so (basename)
    std::string hint;      // processor_match_hint() (patrón/URI)
  };

  // Carga .so desde 'dir' (no recursivo). Devuelve cantidad cargada.
  int load_dir(const std::string& dir, int required_abi = 1);

  // Intenta despachar a la primera strategy que haga match
  bool dispatch(const RequestCtx& ctx, http::response<http::string_body>& out) const;

  // Lista info de todos los processors (plugins)
  std::vector<ProcInfo> list() const;

  // Limpia (delete + dlclose)
  void clear();
  ~ProcessorManager();

private:
  struct Entry {
    void* handle = nullptr;                 // dlopen handle
    IProxyProcessor* proc = nullptr;        // propiedad del manager
    std::string id;                         // p.ej. "youtube-mitm@v1"
    int abi = 0;                            // versión de ABI
    std::string file;                       // basename del .so
    std::string hint;                       // patrón/URI (si el plugin lo expone)
  };
  std::vector<Entry> chain_;
};
