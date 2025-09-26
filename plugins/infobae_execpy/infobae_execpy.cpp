// plugins/infobae_execpy/infobae_execpy.cpp
// Intercepta portada y artículos de infobae.com sin evaluar ?lite=1.
// - Intercepta GET a / (portada) y a rutas de artículo (/seccion/AAAA/MM/DD/...)
// - Si viene ?u=<url>, renderiza ese artículo directo.
// - Bypass explícito: ?raw=1 (deja pasar al sitio original).
// - No intercepta assets (resizer/img, css, js), solo páginas HTML “grandes”.

#include "IProxyProcessor.hpp"
#include <boost/beast/http.hpp>
#include <cstdio>
#include <array>
#include <string>
#include <string_view>
#include <optional>
#include <regex>
#include <iostream>

namespace http = boost::beast::http;

static std::string to_lower(std::string s){ for(char &c: s) c=(char)std::tolower((unsigned char)c); return s; }

static bool is_infobae_host(const std::string& h){
  std::string hl = to_lower(h);
  return hl=="infobae.com" || hl=="www.infobae.com" || hl=="m.infobae.com";
}

// path = target sin query
static std::string_view path_from_target(std::string_view target){
  if (!target.empty() && target[0]=='/'){
    auto q = target.find('?');
    return (q==std::string_view::npos) ? target : target.substr(0,q);
  }
  auto sch = target.find("://");
  if (sch != std::string_view::npos){
    auto slash = target.find('/', sch+3);
    if (slash != std::string_view::npos){
      auto q = target.find('?', slash);
      return (q==std::string_view::npos) ? target.substr(slash)
                                         : target.substr(slash, q-slash);
    }
  }
  return target;
}

static std::optional<std::string> get_qparam(std::string_view target, std::string_view key){
  auto pos = target.find('?');
  if (pos == std::string_view::npos) return std::nullopt;
  auto q = target.substr(pos+1);
  size_t i = 0;
  while (i < q.size()){
    size_t amp = q.find('&', i);
    auto pair = q.substr(i, amp==std::string_view::npos? q.size()-i : amp-i);
    size_t eq = pair.find('=');
    std::string k, v;
    if (eq == std::string_view::npos) { k = std::string(pair); v = ""; }
    else { k = std::string(pair.substr(0,eq)); v = std::string(pair.substr(eq+1)); }
    if (k == key) return v;
    if (amp == std::string_view::npos) break;
    i = amp+1;
  }
  return std::nullopt;
}

static bool query_has_raw(std::string_view target){
  auto v = get_qparam(target, "raw");
  if (!v) return false;
  std::string s = *v; for(char &c: s) c=(char)std::tolower((unsigned char)c);
  return (s=="1" || s=="true" || s=="yes" || s=="y");
}

// Artículo: /seccion/AAAA/MM/DD/...
static bool is_article_path(std::string_view path){
  static const std::regex rx(R"(^/[a-z0-9-]+/\d{4}/\d{2}/\d{2}/)", std::regex::icase);
  return std::regex_search(std::string(path), rx);
}

// Filtrar assets estáticos conocidos (no HTML principal)
static bool looks_like_asset(std::string_view path){
  std::string p(path);
  std::string lp = to_lower(p);
  if (lp.rfind("/resizer/", 0) == 0) return true;
  if (lp.find(".css")  != std::string::npos) return true;
  if (lp.find(".js")   != std::string::npos) return true;
  if (lp.find(".svg")  != std::string::npos) return true;
  if (lp.find(".jpg")  != std::string::npos) return true;
  if (lp.find(".jpeg") != std::string::npos) return true;
  if (lp.find(".png")  != std::string::npos) return true;
  if (lp.find(".webp") != std::string::npos) return true;
  if (lp.find(".gif")  != std::string::npos) return true;
  return false;
}

// Shell-escape para single quotes
static std::string sh_single_quote(const std::string& s){
  std::string o; o.reserve(s.size()+8);
  o.push_back('\'');
  for(char c: s){
    if (c=='\'') o += "'\"'\"'"; else o.push_back(c);
  }
  o.push_back('\'');
  return o;
}

// Ejecuta comando y captura stdout
static std::optional<std::string> run_and_capture_stdout(const std::string& cmd, size_t max_bytes = 2*1024*1024){
  std::string out;
  std::array<char, 4096> buf{};
  FILE* f = popen(cmd.c_str(), "r");
  if (!f) return std::nullopt;
  while (!feof(f)) {
    if (out.size() >= max_bytes) break;
    if (fgets(buf.data(), (int)buf.size(), f)) {
      size_t n = strnlen(buf.data(), buf.size());
      if (out.size() + n > max_bytes) n = max_bytes - out.size();
      out.append(buf.data(), n);
    } else break;
  }
  int rc = pclose(f);
  if (rc == -1) return std::nullopt;
  if (out.empty()) return std::nullopt;
  return out;
}

class InfobaeExecPy final : public IProxyProcessor {
public:
  const char* name() const override { return "infobae-execpy"; }

  bool matches(const RequestCtx& ctx) const override {
    if (ctx.req.method() != http::verb::get) return false;
    if (!is_infobae_host(ctx.host)) return false;

    // Bypass explícito
    auto target_sv = std::string_view(ctx.req.target().data(), ctx.req.target().size());
    if (query_has_raw(target_sv)) return false;

    // Interceptar solo páginas HTML “grandes”: portada o artículo.
    auto path = path_from_target(target_sv);
    if (looks_like_asset(path)) return false;

    bool is_home = (path.empty() || path == "/");
    bool is_art  = is_article_path(path);

    // También interceptar si viene ?u=<url> (modo artículo directo)
    auto q_u = get_qparam(target_sv, "u");
    return is_home || is_art || (q_u && !q_u->empty());
  }

  ProcResult handle(const RequestCtx& ctx) override {
    try {
      const char* py_script_env = std::getenv("INFOBAE_PLUGIN_PY");
      std::string script = py_script_env ? std::string(py_script_env)
                                         : std::string("plugins/infobae_execpy/infobae_stdout.py");
      const char* py_bin_env = std::getenv("INFOBAE_PLUGIN_PYTHON");
      std::string pybin = py_bin_env ? std::string(py_bin_env) : std::string("python3");

      std::string export_view;

      // Si viene ?u=<url>, usarlo
      auto target_sv = std::string_view(ctx.req.target().data(), ctx.req.target().size());
      auto q_u = get_qparam(target_sv, "u");
      if (q_u && !q_u->empty()){
        export_view = "export INFOBAE_VIEW=" + sh_single_quote(*q_u) + "; ";
      } else {
        // Si la ruta es de artículo, construir URL absoluta
        auto path = path_from_target(target_sv);
        if (is_article_path(path)){
          std::string abs = "https://" + ctx.host + std::string(path);
          export_view = "export INFOBAE_VIEW=" + sh_single_quote(abs) + "; ";
        }
      }

      // Ejecutar Python (sin proxy, UTF-8, con CA del sistema)
      std::string cmd = "sh -lc \""
                        "unset http_proxy https_proxy HTTP_PROXY HTTPS_PROXY; "
                        "export NO_PROXY='*' REQUESTS_CA_BUNDLE=${REQUESTS_CA_BUNDLE:-/etc/ssl/certs/ca-certificates.crt}; "
                        "export LC_ALL=C.UTF-8 LANG=C.UTF-8; "
                        "export INFOBAE_HOST=" + sh_single_quote(ctx.host) + "; " +
                        export_view +
                        sh_single_quote(pybin) + " " + sh_single_quote(script) +
                        " 2>/dev/null\"";

      auto html = run_and_capture_stdout(cmd);
      if (!html) {
        http::response<http::string_body> res{http::status::service_unavailable, 11};
        res.set(http::field::content_type, "text/html; charset=utf-8");
        res.set(http::field::cache_control, "no-store");
        res.body() =
          "<!doctype html><meta charset='utf-8'>"
          "<title>infobae-execpy</title>"
          "<h3>infobae-execpy</h3>"
          "<p>No se pudo obtener salida del script de Python.</p>";
        res.prepare_payload();
        return {true, std::move(res)};
      }

      http::response<http::string_body> res{http::status::ok, 11};
      res.set(http::field::content_type, "text/html; charset=utf-8");
      res.set(http::field::cache_control, "no-store");
      res.set(http::field::connection, "close");
      res.body() = std::move(*html);
      res.prepare_payload();
      return {true, std::move(res)};
    } catch (const std::exception& e) {
      std::cerr << "[infobae-execpy] error: " << e.what() << "\n";
      return {false, {}};
    }
  }
};

extern "C" IProxyProcessor* create_processor()      { return new InfobaeExecPy(); }
extern "C" const char*      processor_id()          { return "infobae-execpy@v4"; }
extern "C" int              processor_abi_version() { return 1; }
extern "C" const char*      processor_match_hint()  { return "infobae.com"; }
