// plugins/yt_mitm/yt_mitm.cpp
// YouTube MITM: listado con thumbnail, título (link), autor, descripción, duración y paginación.
// - Intercepta TODAS las requests GET a *.youtube.com (evita passthrough).
// - No muestra "Reproducir con mpv" en el listado.
// - Detección y parseo de Shorts mejorado (shortsVideoRenderer/shortsRenderer/isShorts/badge,
//   URL /shorts/<id>, reelWatchEndpoint), con fallback de duración desde accessibilityData.label.
// - Al abrir /watch?v=<id> o /shorts/<id> (o /?play=<id>) lanza mpv.

#include "IProxyProcessor.hpp"

#include <boost/asio.hpp>
#include <boost/asio/ssl.hpp>
#include <boost/beast.hpp>
#include <boost/beast/ssl.hpp>
#include <boost/beast/http.hpp>
#include <boost/beast/version.hpp>
#include <openssl/ssl.h>

#include <algorithm>
#include <regex>
#include <set>
#include <vector>
#include <optional>
#include <unordered_map>
#include <string>
#include <string_view>
#include <iostream>
#include <cctype>
#include <cstdlib>
#include <limits>

namespace asio  = boost::asio;
namespace ssl   = asio::ssl;
namespace beast = boost::beast;
namespace http  = beast::http;
using tcp = asio::ip::tcp;
using namespace std::literals;

// -------- utils --------
static std::string to_lower(std::string s){ for(char &c: s) c = (char)std::tolower((unsigned char)c); return s; }

static void trim(std::string& s){
  auto ws=[](unsigned char c){ return std::isspace(c)!=0; };
  auto b=std::find_if_not(s.begin(), s.end(), ws);
  auto e=std::find_if_not(s.rbegin(), s.rend(), ws).base();
  if (b<e) s.assign(b,e); else s.clear();
}

static std::string html_escape(const std::string& s){
  std::string o; o.reserve(s.size()*11/10+8);
  for(unsigned char c: s){
    switch(c){
      case '&': o += "&amp;"; break;
      case '<': o += "&lt;"; break;
      case '>': o += "&gt;"; break;
      case '"': o += "&quot;"; break;
      case '\'': o += "&#39"; break;
      default: o.push_back((char)c);
    }
  }
  return o;
}

static std::string url_encode(const std::string& s){
  static const char hex[]="0123456789ABCDEF";
  std::string o; o.reserve(s.size()*3);
  for(unsigned char c: s){
    if (std::isalnum(c)||c=='-'||c=='_'||c=='.'||c=='~') o.push_back((char)c);
    else { o.push_back('%'); o.push_back(hex[c>>4]); o.push_back(hex[c&15]); }
  }
  return o;
}

static std::string url_decode(std::string_view s){
  std::string o; o.reserve(s.size());
  auto hexv=[](char x)->int{
    if(x>='0'&&x<='9')return x-'0';
    if(x>='a'&&x<='f')return x-'a'+10;
    if(x>='A'&&x<='F')return x-'A'+10;
    return -1;
  };
  for(size_t i=0;i<s.size();++i){
    if(s[i]=='%'&&i+2<s.size()){
      int a=hexv(s[i+1]), b=hexv(s[i+2]);
      if(a>=0&&b>=0){ o.push_back((char)((a<<4)|b)); i+=2; continue; }
    }
    o.push_back(s[i]=='+'?' ':(char)s[i]);
  }
  return o;
}

static std::unordered_map<std::string,std::string> parse_query(std::string_view target){
  std::unordered_map<std::string,std::string> out;
  auto qpos=target.find('?'); if(qpos==std::string_view::npos) return out;
  auto qs=target.substr(qpos+1);
  size_t i=0;
  while(i<qs.size()){
    size_t amp=qs.find('&',i);
    auto pair=qs.substr(i, amp==std::string_view::npos? qs.size()-i:amp-i);
    size_t eq=pair.find('=');
    if(eq==std::string_view::npos) out[url_decode(pair)]="";
    else out[url_decode(pair.substr(0,eq))]=url_decode(pair.substr(eq+1));
    if(amp==std::string_view::npos) break;
    i=amp+1;
  }
  return out;
}

static bool is_youtube_host(std::string h){
  h=to_lower(std::move(h));
  return h=="youtube.com"||h=="www.youtube.com"||h=="m.youtube.com"||h=="consent.youtube.com";
}
static bool is_valid_youtube_id(const std::string& id){
  static const std::regex rx(R"(^[A-Za-z0-9_-]{11}$)");
  return std::regex_match(id, rx);
}

// -------- model --------
struct VideoItem { std::string id, title, description, duration, author; bool is_shorts = false; };

// -------- HTML parsing helpers --------
static std::string extract_near(const std::string& html, size_t pos, const std::regex& rx, size_t radius){
  size_t start=(pos>radius? pos-radius:0), end=std::min(html.size(), pos+radius);
  std::string sub=html.substr(start,end-start);
  std::smatch m;
  if(std::regex_search(sub,m,rx)) return m[1].str();
  return {};
}

static std::string duration_from_accessibility_label(const std::string& label){
  { std::regex rx(R"((\d+)\s*minute[s]?\D+(\d+)\s*second[s]?)", std::regex::icase); std::smatch m;
    if (std::regex_search(label, m, rx)) { int mm=std::stoi(m[1].str()), ss=std::stoi(m[2].str()); if (ss>=60) ss=59; char b[8]; std::snprintf(b,sizeof(b),"%d:%02d",mm,ss); return b; } }
  { std::regex rx(R"((\d+)\s*second[s]?)", std::regex::icase); std::smatch m;
    if (std::regex_search(label, m, rx)) { int ss=std::stoi(m[1].str()); if (ss>=60){ char b[8]; std::snprintf(b,sizeof(b),"%d:%02d",ss/60,ss%60); return b; } char b[8]; std::snprintf(b,sizeof(b),"0:%02d",ss); return b; } }
  { std::regex rx(R"((\d+)\s*minute[s]?)", std::regex::icase); std::smatch m;
    if (std::regex_search(label, m, rx)) { int mm=std::stoi(m[1].str()); char b[8]; std::snprintf(b,sizeof(b),"%d:00",mm); return b; } }
  return {};
}

static void title_author_from_accessibility_label(const std::string& label,
                                                  std::string& title_out,
                                                  std::string& author_out){
  std::string s = label;
  { std::regex rx(R"(\s+[-–—]\s*YouTube Shorts\s*$)", std::regex::icase); s = std::regex_replace(s, rx, ""); }
  { std::regex rx(R"(\s+[-–—]\s*(\d+\s*(?:second|seconds|segundo|segundos))\s*$)", std::regex::icase); s = std::regex_replace(s, rx, ""); }
  { std::regex rx(R"((.*)\s+\bby\b\s+(.*))", std::regex::icase); std::smatch m;
    if (title_out.empty() && std::regex_match(s, m, rx)){ title_out  = m[1].str(); author_out = m[2].str(); return; } }
  { std::regex rx(R"((.*)\s+\bde\b\s+(.*))", std::regex::icase); std::smatch m;
    if (title_out.empty() && std::regex_match(s, m, rx)){ title_out  = m[1].str(); author_out = m[2].str(); return; } }
  if (title_out.empty()) title_out = s;
}

// Busca una posición alternativa (bloque /shorts/<id> o reelWatchEndpoint)
static std::optional<size_t> find_alt_pos_for_id(const std::string& html, const std::string& id){
  const std::regex rx_shorts_url   (R"YT(/shorts/([A-Za-z0-9_-]{11}))YT");
  const std::regex rx_reel_endpoint(R"YT("reelWatchEndpoint"\s*:\s*\{[^}]*"(?:videoId|shortsVideoId)"\s*:\s*"([A-Za-z0-9_-]{11})")YT");
  for(std::sregex_iterator it(html.begin(), html.end(), rx_shorts_url), e; it!=e; ++it)
    if ((*it)[1].str()==id) return static_cast<size_t>(it->position());
  for(std::sregex_iterator it(html.begin(), html.end(), rx_reel_endpoint), e; it!=e; ++it)
    if ((*it)[1].str()==id) return static_cast<size_t>(it->position());
  return std::nullopt;
}

// -------- parse videos --------
static std::vector<VideoItem> parse_videos_from_html(const std::string& html, size_t skip, size_t maxn){
  std::vector<VideoItem> out; std::set<std::string> seen;

  const std::regex rx_id           (R"YT("videoId"\s*:\s*"([A-Za-z0-9_-]{11})")YT");
  const std::regex rx_title_runs   (R"YT("title"\s*:\s*\{[^}]*"runs"\s*:\s*\[\s*\{\s*"text"\s*:\s*"([^"]{1,200})")YT");
  const std::regex rx_title_simple (R"YT("title"\s*:\s*\{[^}]*"simpleText"\s*:\s*"([^"]{1,200})")YT");
  const std::regex rx_headline     (R"YT("headline"\s*:\s*\{[^}]*"simpleText"\s*:\s*"([^"]{1,200})")YT");
  const std::regex rx_overlay_title(R"YT("reelPlayerOverlayRenderer"[^}]*"title"[^}]*"simpleText"\s*:\s*"([^"]{1,200})")YT");
  const std::regex rx_author       (R"YT("(?:longBylineText|shortBylineText|ownerText)"\s*:\s*\{[^}]*"runs"\s*:\s*\[\s*\{\s*"text"\s*:\s*"([^"]{1,200})")YT");
  const std::regex rx_len          (R"YT("lengthText"\s*:\s*\{[^}]*"simpleText"\s*:\s*"([0-9:]{1,8})")YT");
  const std::regex rx_desc         (R"YT("(?:descriptionSnippet|detailedMetadataSnippets)"\s*:\s*\[[^\]]*"text"\s*:\s*"([^"]{1,300})")YT");
  const std::regex rx_shortlock_desc(R"YT("shortsLockupViewModel"[^}]*"videoDescription"[^}]*"content"\s*:\s*"([^"]{1,300})")YT");
  const std::regex rx_access_label (R"YT("accessibilityData"\s*:\s*\{\s*"label"\s*:\s*"([^"]{1,200})")YT");

  const std::regex rx_shorts_renderer1(R"YT("shortsVideoRenderer"\s*:)YT");
  const std::regex rx_shorts_renderer2(R"YT("shortsRenderer"\s*:)YT");
  const std::regex rx_shorts_flag     (R"YT("isShorts"\s*:\s*true)YT");
  const std::regex rx_shorts_badge    (R"YT("thumbnailOverlayTimeStatusRenderer"[^}]*"text"[^}]*"SHORTS")YT");
  const std::regex rx_shorts_url_id   (R"YT(/shorts/([A-Za-z0-9_-]{11}))YT");
  const std::regex rx_reel_endpoint   (R"YT("reelWatchEndpoint"\s*:\s*\{[^}]*"(?:videoId|shortsVideoId)"\s*:\s*"([A-Za-z0-9_-]{11})")YT");

  for(std::sregex_iterator it(html.begin(), html.end(), rx_id), e; it!=e; ++it){
    std::string id=(*it)[1].str();
    if(!seen.insert(id).second) continue;
    if(out.size()>=skip+maxn) break;

    VideoItem v; v.id=id; size_t pos=(size_t)it->position();

    v.title       = extract_near(html,pos,rx_title_runs,   9000);
    if (v.title.empty()) v.title = extract_near(html,pos,rx_title_simple,9000);
    if (v.title.empty()) v.title = extract_near(html,pos,rx_headline,    9000);
    if (v.title.empty()) v.title = extract_near(html,pos,rx_overlay_title,9000);
    v.author      = extract_near(html,pos,rx_author,      9000);
    v.description = extract_near(html,pos,rx_desc,        9000);
    if (v.description.empty()) v.description = extract_near(html,pos,rx_shortlock_desc,9000);
    v.duration    = extract_near(html,pos,rx_len,         9000);

    // detect shorts
    {
      size_t start=(pos>8000?pos-8000:0), end=std::min(html.size(), pos+8000);
      std::string sub=html.substr(start,end-start);
      bool shorts=false;
      if(std::regex_search(sub,rx_shorts_renderer1)||std::regex_search(sub,rx_shorts_renderer2)||
         std::regex_search(sub,rx_shorts_flag)||std::regex_search(sub,rx_shorts_badge))
        shorts=true;
      if(!shorts){
        for(std::sregex_iterator si(sub.begin(),sub.end(),rx_shorts_url_id),se;si!=se;++si)
          if((*si)[1].str()==id){shorts=true;break;}
      }
      if(!shorts){
        for(std::sregex_iterator si(sub.begin(),sub.end(),rx_reel_endpoint),se;si!=se;++si)
          if((*si)[1].str()==id){shorts=true;break;}
      }
      v.is_shorts=shorts;
    }

    // fallback desde accessibility label
    {
      size_t start=(pos>6000?pos-6000:0), end=std::min(html.size(), pos+6000);
      std::string sub=html.substr(start,end-start);
      std::smatch m;
      if(std::regex_search(sub,m,rx_access_label)){
        if(v.duration.empty()){
          auto dd=duration_from_accessibility_label(m[1].str());
          if(!dd.empty()) v.duration=dd;
        }
        if(v.title.empty()||v.author.empty()){
          std::string t=v.title,a=v.author;
          title_author_from_accessibility_label(m[1].str(),t,a);
          if(v.title.empty()) v.title=t;
          if(v.author.empty()) v.author=a;
        }
      }
    }

    auto clean=[](std::string& s){
      for(size_t p=0;(p=s.find("\\u0026"))!=std::string::npos;) s.replace(p,6,"&");
      for(size_t p=0;(p=s.find("\\/"))!=std::string::npos;) s.replace(p,2,"/");
      for(size_t p=0;(p=s.find("\\\""))!=std::string::npos;) s.replace(p,2,"\"");
      for(size_t p=0;(p=s.find("\\n"))!=std::string::npos;) s.replace(p,2," ");
      for(size_t p=0;(p=s.find("\\t"))!=std::string::npos;) s.replace(p,2," ");
      for(size_t p=0;(p=s.find("\\\\"))!=std::string::npos;) s.replace(p,2,"\\");
      trim(s);
      if(!s.empty()&&s.back()=='\\') s.pop_back();
    };
    clean(v.title); clean(v.author); clean(v.duration); clean(v.description);

    out.push_back(std::move(v));
  }

  if(skip>=out.size()) return {};
  size_t take=std::min(maxn, out.size()-skip);
  return std::vector<VideoItem>(out.begin()+skip, out.begin()+skip+take);
}

// -------- render HTML --------
static std::string render_youtube_list_html(const std::vector<VideoItem>& vids,const std::string& q,int page){
  std::string h;
  h+="<!DOCTYPE html><html><head><meta charset=\"utf-8\"><title>YouTube (MITM)</title>";
  h+="<style>body{font-family:Arial,Helvetica,sans-serif;background:#f1e7d3} img{display:block} .row{margin:10px 0} .meta{color:#555;font-size:90%} .badge{background:#ff004f;color:#fff;border-radius:4px;padding:2px 6px;font-size:80%;margin-left:6px}</style>";
  h+="</head><body>";
  h+="<h1>YouTube (MITM)</h1>";
  h+="<form action=\"/\" method=\"GET\">Buscar: <input type=\"text\" name=\"ytmitm_q\" value=\""+html_escape(q)+"\"> <input type=\"submit\" value=\"Ir\"></form>";

  if(vids.empty()){
    h+="<p>No se encontraron resultados.</p>";
    h+="<p><a href=\"/?ytmitm_page="+std::to_string(page+1)+"\">M&aacute;s &raquo;</a></p>";
    h+="</body></html>";
    return h;
  }

  const int W=160, H=90;
  for(auto const& v: vids){
    std::string thumb="https://i.ytimg.com/vi/"+v.id+"/hqdefault.jpg";
    std::string link = v.is_shorts ? ("/shorts/" + v.id) : ("/watch?v=" + v.id);

    h+="<div class='row'><table border=\"0\" cellpadding=\"4\" cellspacing=\"0\" width=\"100%\"><tr>";
    h+="<td valign=\"top\" width=\""+std::to_string(W+10)+"\"><a href=\""+link+"\"><img src=\""+thumb+"\" width=\""+std::to_string(W)+"\" height=\""+std::to_string(H)+"\" alt=\"thumb\"></a></td>";
    h+="<td valign=\"top\">";
    h+="<a href=\""+link+"\"><b>"+html_escape(v.title.empty()?v.id:v.title)+"</b></a>";
    if (v.is_shorts) h+=" <span class='badge'>SHORTS</span>";
    h+="<br>";
    if(!v.author.empty())   h+="<span class='meta'>Canal/Autor: "+html_escape(v.author)+"</span><br>";
    if(!v.duration.empty()) h+="<span class='meta'>Duraci&oacute;n: "+html_escape(v.duration)+"</span><br>";
    if(!v.description.empty()) h+="<div class='meta'><small>"+html_escape(v.description)+"</small></div>";
    h+="</td></tr></table></div><hr>";
  }

  h+="<p>";
  if(page>0)
    h+="<a href=\"/?ytmitm_q="+url_encode(q)+"&ytmitm_page="+std::to_string(page-1)+"\">&laquo; Anteriores</a> &nbsp; ";
  h+="<a href=\"/?ytmitm_q="+url_encode(q)+"&ytmitm_page="+std::to_string(page+1)+"\">M&aacute;s &raquo;</a></p>";

  h+="</body></html>";
  return h;
}

// -------- lanzar mpv --------
static void launch_mpv_for_id(const std::string& id){
  if(!is_valid_youtube_id(id)) return;
  std::string url="https://www.youtube.com/watch?v="+id; // también sirve para shorts
  std::string cmd=
    "sh -lc 'mkdir -p \"$HOME/.cache/ytmitm\"; "
    "LOG=\"$HOME/.cache/ytmitm/mpv-$(date +%s).log\"; "
    "export DISPLAY=\"${DISPLAY:-:0}\"; "
    "setsid -f mpv --no-terminal --vo=x11 --hwdec=no --framedrop=vo "
    "--vd-lavc-threads=1 "
    "--ytdl-format=\"bestvideo[height<=360][fps<=30][vcodec*=avc1]+bestaudio[acodec*=mp4a]/best[height<=360]/worst\" "
    "--audio-samplerate=44100 --video-sync=audio --autofit=640x480 --force-window=immediate "
    "'" + url + "' >\"$LOG\" 2>&1 '";
  std::ignore = std::system(cmd.c_str());
}

// -------- fetch upstream --------
static http::response<http::vector_body<unsigned char>>
fetch_upstream_tls(const std::string& host,const std::string& target,const http::request<http::string_body>& client_req){
  asio::io_context ioc;
  ssl::context ctx(ssl::context::tls_client);
  ::SSL_CTX_set_min_proto_version(ctx.native_handle(), TLS1_2_VERSION);
#if defined(TLS1_3_VERSION)
  ::SSL_CTX_set_max_proto_version(ctx.native_handle(), TLS1_3_VERSION);
#endif

  tcp::resolver resolver(ioc);
  auto results=resolver.resolve(host,"443");
  beast::ssl_stream<beast::tcp_stream> stream(ioc,ctx);

  if(!SSL_set_tlsext_host_name(stream.native_handle(), host.c_str()))
    throw std::runtime_error("SNI set failed");

  beast::get_lowest_layer(stream).connect(results);
  stream.handshake(ssl::stream_base::client);

  http::request<http::string_body> req{client_req.method(), target, 11};

  for(auto const& h: client_req){
    auto n=to_lower(std::string(h.name_string()));
    if(n=="proxy-connection"||n=="connection"||n=="proxy-authorization"||n=="proxy-authenticate"||n=="accept-encoding")
      continue;
    req.set(std::string(h.name_string()), h.value());
  }
  req.set(http::field::host, host);
  req.set(http::field::connection, "close");
  req.set(http::field::accept_encoding, "identity");

  http::write(stream, req);

  beast::flat_buffer buffer;
  http::response_parser<http::vector_body<unsigned char>> parser;
  parser.header_limit(512*1024);
  parser.body_limit((std::numeric_limits<std::uint64_t>::max)());
  if(client_req.method()==http::verb::head) parser.skip(true);

  http::read(stream, buffer, parser);
  auto res=parser.release();

  beast::error_code ec;
  stream.shutdown(ec);
  return res;
}

static http::response<http::vector_body<unsigned char>>
fetch_upstream_http(const std::string& host,const std::string& target,const http::request<http::string_body>& client_req){
  asio::io_context ioc;
  tcp::resolver resolver(ioc);
  auto results=resolver.resolve(host,"80");
  beast::tcp_stream stream(ioc);
  stream.connect(results);

  http::request<http::string_body> req{client_req.method(), target, 11};

  for(auto const& h: client_req){
    auto n=to_lower(std::string(h.name_string()));
    if(n=="proxy-connection"||n=="connection"||n=="proxy-authorization"||n=="proxy-authenticate"||n=="accept-encoding")
      continue;
    req.set(std::string(h.name_string()), h.value());
  }
  req.set(http::field::host, host);
  req.set(http::field::connection, "close");
  req.set(http::field::accept_encoding, "identity");

  http::write(stream, req);

  beast::flat_buffer buffer;
  http::response_parser<http::vector_body<unsigned char>> parser;
  parser.header_limit(512*1024);
  parser.body_limit((std::numeric_limits<std::uint64_t>::max)());
  if(client_req.method()==http::verb::head) parser.skip(true);

  http::read(stream, buffer, parser);
  auto res=parser.release();

  beast::error_code ec;
  stream.socket().shutdown(tcp::socket::shutdown_both, ec);
  return res;
}

// -------- plugin --------
class YoutubeProcessor final : public IProxyProcessor {
public:
  const char* name() const override { return "youtube-mitm"; }

  // AHORA: match amplio para cualquier GET a *.youtube.com
  bool matches(const RequestCtx& ctx) const override {
    return is_youtube_host(ctx.host) && ctx.req.method()==http::verb::get;
  }

  ProcResult handle(const RequestCtx& ctx) override {
    try {
      auto tgt = std::string(ctx.req.target());
      auto qparams = parse_query(tgt);

      // /?play=<id> -> lanzar mpv
      if (qparams.count("play")){
        std::string vid = qparams["play"];
        if (is_valid_youtube_id(vid)) launch_mpv_for_id(vid);
        http::response<http::string_body> res{http::status::ok, 11};
        res.set(http::field::content_type, "text/html; charset=utf-8");
        res.set(http::field::cache_control, "no-store");
        res.body() = "<!DOCTYPE html><meta charset='utf-8'><p>Intentando reproducir con <b>mpv</b> el video: "+vid+".</p>";
        res.prepare_payload();
        return {true, std::move(res)};
      }

      // /watch?v=... -> lanzar mpv
      if (tgt.rfind("/watch",0)==0){
        std::string vid = qparams.count("v") ? qparams["v"] : "";
        if (is_valid_youtube_id(vid)) launch_mpv_for_id(vid);
        http::response<http::string_body> res{http::status::ok, 11};
        res.set(http::field::content_type, "text/html; charset=utf-8");
        res.set(http::field::cache_control, "no-store");
        res.body() = "<!DOCTYPE html><meta charset='utf-8'><p>Reproduciendo con <b>mpv</b>: "+vid+".</p>";
        res.prepare_payload();
        return {true, std::move(res)};
      }

      // /shorts/<id> -> lanzar mpv
      if (tgt.rfind("/shorts/",0)==0){
        std::string id = tgt.substr(std::string("/shorts/").size());
        auto cut = id.find_first_of("?#&/"); if (cut!=std::string::npos) id.resize(cut);
        if (is_valid_youtube_id(id)) launch_mpv_for_id(id);
        http::response<http::string_body> res{http::status::ok, 11};
        res.set(http::field::content_type, "text/html; charset=utf-8");
        res.set(http::field::cache_control, "no-store");
        res.body() = "<!DOCTYPE html><meta charset='utf-8'><p>Reproduciendo (Shorts) con <b>mpv</b>: "+id+".</p>";
        res.prepare_payload();
        return {true, std::move(res)};
      }

      // ---------- listados ----------
      std::string q = qparams.count("ytmitm_q")? qparams["ytmitm_q"] : "";
      int page = 0; if (qparams.count("ytmitm_page")){ try { page = std::stoi(qparams["ytmitm_page"]); } catch(...) {} if (page<0) page=0; }
      const size_t PAGE = 5; size_t skip = (size_t)page * PAGE;

      // Request "curl-like"
      auto make_curlish = [](const std::string& host, const std::string& path){
        http::request<http::string_body> r{http::verb::get, path, 11};
        r.set(http::field::user_agent,"Dillo/3.2.0");
        r.set(http::field::accept,"text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8");
        r.set(http::field::referer,"https://youtube.com/");
        r.set("DNT","1");
        r.set(http::field::pragma,"no-cache");
        r.set(http::field::cache_control,"no-cache");
        r.set(http::field::host, host);
        r.set(http::field::connection,"close");
        r.set(http::field::accept_encoding,"identity");
        return r;
      };

      http::response<http::vector_body<unsigned char>> up;
      if (!q.empty()){
        auto req_res = make_curlish("www.youtube.com", "/results?search_query="+url_encode(q)+"&app=desktop");
        up = fetch_upstream_tls("www.youtube.com", std::string(req_res.target()), req_res);
      } else {
        try {
          auto req_tr = make_curlish("www.youtube.com", "/feed/trending?app=desktop");
          up = fetch_upstream_tls("www.youtube.com", std::string(req_tr.target()), req_tr);
        } catch(...) {
          auto req_home = make_curlish("www.youtube.com", "/?app=desktop");
          up = fetch_upstream_tls("www.youtube.com", std::string(req_home.target()), req_home);
        }
      }

      std::string html(up.body().begin(), up.body().end());
      auto vids = parse_videos_from_html(html, skip, PAGE);
      if (vids.empty()){
        auto req_m = make_curlish("m.youtube.com", q.empty()? "/" : ("/results?search_query="+url_encode(q)));
        auto up2 = fetch_upstream_tls("m.youtube.com", std::string(req_m.target()), req_m);
        std::string html2(up2.body().begin(), up2.body().end());
        vids = parse_videos_from_html(html2, skip, PAGE);
      }

      http::response<http::string_body> res{http::status::ok, 11};
      res.set(http::field::content_type, "text/html; charset=utf-8");
      res.set(http::field::cache_control, "no-store");
      res.body() = render_youtube_list_html(vids, q, page);
      res.prepare_payload();
      return {true, std::move(res)};

    } catch (std::exception const& e) {
      std::cerr << "[yt-plugin] error: " << e.what() << "\n";
      return {false, {}};
    }
  }
};

// ---- C exports ----
extern "C" IProxyProcessor* create_processor() { return new YoutubeProcessor(); }
extern "C" const char* processor_id() { return "youtube-mitm@v8-catchall"; }
extern "C" int processor_abi_version() { return 1; }
extern "C" const char* processor_match_hint() { return "youtube.com"; }
