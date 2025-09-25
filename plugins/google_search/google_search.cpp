// plugins/google_search/google_search.cpp
// Redirige todo host google.* a https://lite.duckduckgo.com/lite/ (302 Found)
// mostrando la URL de DDG en la barra del navegador.

#include "IProxyProcessor.hpp"

#include <string>
#include <string_view>
#include <unordered_map>
#include <regex>
#include <cctype>

using namespace std;
namespace http = boost::beast::http;

// ---- utils ----
static string to_lower(string s){ for(char& c: s) c=(char)tolower((unsigned char)c); return s; }

static string url_encode(const string& s){
  static const char hex[]="0123456789ABCDEF";
  string o; o.reserve(s.size()*3);
  for(unsigned char c: s){
    if(isalnum(c)||c=='-'||c=='_'||c=='.'||c=='~') o.push_back((char)c);
    else { o.push_back('%'); o.push_back(hex[c>>4]); o.push_back(hex[c&15]); }
  }
  return o;
}

static string url_decode(string_view s){
  auto hexv=[](char x)->int{
    if(x>='0'&&x<='9')return x-'0';
    if(x>='a'&&x<='f')return x-'a'+10;
    if(x>='A'&&x<='F')return x-'A'+10;
    return -1;
  };
  string o; o.reserve(s.size());
  for(size_t i=0;i<s.size();++i){
    if(s[i]=='%' && i+2<s.size()){
      int a=hexv(s[i+1]), b=hexv(s[i+2]);
      if(a>=0&&b>=0){ o.push_back((char)((a<<4)|b)); i+=2; continue; }
    }
    o.push_back(s[i]=='+'? ' ' : (char)s[i]);
  }
  return o;
}

static unordered_map<string,string> parse_query(string_view target){
  unordered_map<string,string> out;
  auto qpos = target.find('?'); if (qpos==string_view::npos) return out;
  auto qs = target.substr(qpos+1);
  size_t i=0;
  while(i<qs.size()){
    size_t amp = qs.find('&', i);
    auto pair = qs.substr(i, amp==string_view::npos? qs.size()-i : amp-i);
    size_t eq = pair.find('=');
    if (eq==string_view::npos) out[string(pair)] = "";
    else out[string(pair.substr(0,eq))] = string(pair.substr(eq+1));
    if (amp==string_view::npos) break;
    i = amp+1;
  }
  unordered_map<string,string> dec;
  for(auto& kv: out) dec[url_decode(kv.first)] = url_decode(kv.second);
  return dec;
}

static unordered_map<string,string> parse_form_urlencoded(const string& body){
  unordered_map<string,string> out;
  size_t i=0;
  while(i<body.size()){
    size_t amp = body.find('&', i);
    auto pair = body.substr(i, (amp==string::npos? body.size()-i : amp-i));
    size_t eq = pair.find('=');
    if (eq==string::npos) out[url_decode(pair)] = "";
    else out[url_decode(pair.substr(0,eq))] = url_decode(pair.substr(eq+1));
    if (amp==string::npos) break;
    i = amp+1;
  }
  return out;
}

static bool is_google_host(string h){
  h = to_lower(std::move(h));
  static const regex rx(R"((^|\.)google\.[a-z.]+$)", regex::icase);
  return regex_search(h, rx);
}

// ---- plugin ----
class GoogleRedirectDDGLite final : public IProxyProcessor {
public:
  const char* name() const override { return "google-redirect-to-ddg-lite"; }

  bool matches(const RequestCtx& ctx) const override {
    if (!is_google_host(ctx.host)) return false;
    auto m = ctx.req.method();
    return (m==http::verb::get || m==http::verb::post);
  }

  ProcResult handle(const RequestCtx& ctx) override {
    try{
      auto qp = parse_query(string(ctx.req.target()));
      string q = qp.count("q")? qp["q"] : "";

      if (q.empty() && ctx.req.method()==http::verb::post){
        auto ct = ctx.req.find(http::field::content_type);
        if (ct!=ctx.req.end()){
          string cts = to_lower(string(ct->value()));
          if (cts.find("application/x-www-form-urlencoded")!=string::npos){
            auto form = parse_form_urlencoded(ctx.req.body());
            if (form.count("q")) q = form["q"];
          }
        }
      }

      string ddg = "https://lite.duckduckgo.com/lite/";
      if (!q.empty()) ddg += "?q=" + url_encode(q);

      http::response<http::string_body> res{http::status::found, 11};
      res.set(http::field::location, ddg);
      res.set(http::field::cache_control, "no-store");
      res.set(http::field::content_type, "text/html; charset=utf-8");
      res.set(http::field::connection, "close");
      res.body() =
        "<!doctype html><meta charset=utf-8>"
        "<title>Redirecting…</title>"
        "<p>Redirecting to <a href='" + ddg + "'>DuckDuckGo&nbsp;Lite</a>…</p>";
      res.prepare_payload();
      return {true, std::move(res)};
    }catch(const std::exception&){
      return {false, {}};
    }
  }
};

// export C ABI
extern "C" IProxyProcessor* create_processor() { return new GoogleRedirectDDGLite(); }
extern "C" const char* processor_id()         { return "google-redirect-ddg-lite@v1"; }
extern "C" int         processor_abi_version(){ return 1; }
extern "C" const char* processor_match_hint() { return "google.*"; }
