#include "ProcessorManager.hpp"
#include <filesystem>
#include <dlfcn.h>     // dlopen, dlsym, dladdr
#include <iostream>

namespace fs = std::filesystem;

void ProcessorManager::clear() {
  for (auto& e : chain_) { delete e.proc; if (e.handle) dlclose(e.handle); }
  chain_.clear();
}

ProcessorManager::~ProcessorManager() { clear(); }

int ProcessorManager::load_dir(const std::string& dir, int required_abi) {
  int loaded = 0;
  if (!fs::exists(dir)) return 0;

  for (const auto& ent : fs::directory_iterator(dir)) {
    if (!ent.is_regular_file()) continue;
    const auto path = ent.path().string();
    const auto &ext = ent.path().extension();
    if (ext != ".so" && path.find(".so.") == std::string::npos) continue;

    void* h = dlopen(path.c_str(), RTLD_NOW);
    if (!h) { std::cerr << "dlopen: " << dlerror() << "\n"; continue; }

    using CreateFn = IProxyProcessor* (*)();
    using IdFn     = const char* (*)();
    using AbiFn    = int (*)();
    using HintFn   = const char* (*)();

    auto id_fn   = reinterpret_cast<IdFn>(dlsym(h, "processor_id"));
    auto abi_fn  = reinterpret_cast<AbiFn>(dlsym(h, "processor_abi_version"));
    auto hint_fn = reinterpret_cast<HintFn>(dlsym(h, "processor_match_hint"));
    auto crt_fn  = reinterpret_cast<CreateFn>(dlsym(h, "create_processor"));

    if (!abi_fn || !crt_fn) {
      std::cerr << "invalid exports in " << path << " (need create_processor + processor_abi_version)\n";
      dlclose(h);
      continue;
    }

    int abi = abi_fn();
    if (abi != required_abi) {
      std::cerr << "ABI mismatch in " << path << " ("<<abi<<" != "<<required_abi<<")\n";
      dlclose(h);
      continue;
    }

    IProxyProcessor* p = crt_fn();
    if (!p) { std::cerr << "create_processor returned null in " << path << "\n"; dlclose(h); continue; }

    // Obtener nombre de archivo real a partir de un símbolo del .so
    std::string file_basename = fs::path(path).filename().string();
    {
      Dl_info info{};
      if (crt_fn && dladdr((void*)crt_fn, &info) && info.dli_fname) {
        try {
          file_basename = fs::path(info.dli_fname).filename().string();
        } catch (...) { /* fallback a path */ }
      }
    }

    std::string id = id_fn ? std::string(id_fn()) : std::string{};
    std::string hint = hint_fn ? std::string(hint_fn()) : std::string{};

    Entry e;
    e.handle = h;
    e.proc   = p;
    e.id     = std::move(id);
    e.abi    = abi;
    e.file   = std::move(file_basename);
    e.hint   = std::move(hint);

    chain_.push_back(std::move(e));
    ++loaded;
  }
  return loaded;
}

bool ProcessorManager::dispatch(const RequestCtx& ctx, http::response<http::string_body>& out) const {
  for (auto& e : chain_) {
    if (e.proc->matches(ctx)) {
      auto r = e.proc->handle(ctx);
      if (r.handled) { out = std::move(r.res); return true; }
    }
  }
  return false;
}

std::vector<ProcessorManager::ProcInfo> ProcessorManager::list() const {
  std::vector<ProcInfo> v; v.reserve(chain_.size());
  for (auto& e : chain_) {
    v.push_back(ProcInfo{
      e.proc ? std::string(e.proc->name()) : std::string("(null)"),
      e.id,
      e.abi,
      e.file,
      e.hint
    });
  }
  return v;
}
