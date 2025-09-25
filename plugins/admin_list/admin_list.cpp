#include "IProxyProcessor.hpp"
#include <boost/beast/http.hpp>
#include <string>
#include <vector>
#include <sstream>

namespace http = boost::beast::http;

static std::string host_no_port(std::string h) {
  if (!h.empty() && h.front()=='[') {
    auto rb=h.rfind(']');
    if (rb!=std::string::npos) { auto c=h.find(':',rb); if(c!=std::string::npos) h.resize(rb+1); return h; }
  }
  auto c=h.find(':'); if (c!=std::string::npos) h.resize(c); return h;
}

class AdminListPlugin final : public IProxyProcessor {
public:
  const char* name() const override { return "admin-list"; }

  bool matches(const RequestCtx& ctx) const override {
    if (ctx.req.method() != http::verb::get) return false;
    std::string h = host_no_port(ctx.host);
    return (h=="localhost" || h=="127.0.0.1" || h=="::1");
  }

  ProcResult handle(const RequestCtx& ctx) override {
    // El host inyecta esta cabecera con "name|file|hint\n..."
    auto it = ctx.req.find("X-Proxy-Processors");
    if (it == ctx.req.end()) return {false, {}};

    struct Row { std::string name, file, hint; };
    std::vector<Row> rows;

    {
      std::string data = std::string(it->value());
      std::istringstream iss(data);
      std::string line;
      while (std::getline(iss, line)) {
        if (line.empty()) continue;
        size_t p1=line.find('|'); if (p1==std::string::npos) continue;
        size_t p2=line.find('|', p1+1); if (p2==std::string::npos) continue;
        Row r;
        r.name = line.substr(0,p1);
        r.file = line.substr(p1+1, p2-p1-1);
        r.hint = line.substr(p2+1);
        rows.push_back(std::move(r));
      }
    }

    std::string html;
    html += "<!DOCTYPE html><html><head><meta charset='utf-8'><title>Proxy Processors</title>";
    html += "<style>body{font-family:sans-serif}table{border-collapse:collapse;margin-top:8px}"
            "td,th{border:1px solid #ccc;padding:6px}</style>";
    html += "</head><body>";
    html += "<h1>Strategies / Processors</h1>";
    html += "<table><tr><th>#</th><th>Procesador</th><th>Archivo</th><th>Patr&oacute;n (URI)</th></tr>";
    for (size_t i=0;i<rows.size();++i){
      html += "<tr><td>" + std::to_string(i+1) + "</td><td>" + rows[i].name + "</td><td>" + rows[i].file + "</td><td>" + rows[i].hint + "</td></tr>";
    }
    html += "</table>";
    html += "<p>Servido por el plugin <b>admin-list</b>. Coloc&aacute; los nuevos plugins en <code>plugins/</code> y reinici&aacute; o activ&aacute; hot-reload si lo implementaste.</p>";
    html += "</body></html>";

    http::response<http::string_body> res{http::status::ok, 11};
    res.set(http::field::content_type, "text/html; charset=utf-8");
    res.set(http::field::cache_control, "no-store");
    res.body() = std::move(html);
    res.prepare_payload();
    return {true, std::move(res)};
  }
};

extern "C" IProxyProcessor* create_processor() { return new AdminListPlugin(); }
extern "C" const char* processor_id() { return "admin-list@v1"; }
extern "C" int processor_abi_version() { return 1; }
extern "C" const char* processor_match_hint() { return "localhost:3128"; }   // patrón/URI
