// src/forward_proxy_mitm.cpp
// ------------------------------------------------------------
// Forward proxy con CONNECT con dos modos y MITM selectivo:
//   - Passthrough (default): no hace MITM; TLS end-to-end.
//   - Modo compatibilidad (MITM): se activa si se pasan --ca-crt & --ca-key o --gen-site-cert.
//   - MITM selectivo: solo se realiza MITM para hosts que:
//       * estén en --mitm-hosts (coma-separados), o
//       * coincidan (substring, case-insensitive) con algún processor_match_hint() de los plugins.
//
// Build (Arch):
//   g++ -O2 -std=c++20 src/ProcessorManager.cpp src/forward_proxy_mitm.cpp -o forward_proxy_mitm \
//       -Iinclude -lssl -lcrypto -lpthread -lboost_system -ldl
//
// Run examples:
//
//   # PASSTHROUGH (default)
//   ./forward_proxy_mitm 127.0.0.1 3128
//
//   # MITM global via script (pero MITM solo ocurrirá para hosts seleccionados)
//   ./forward_proxy_mitm 127.0.0.1 3128 \
//     --leaf-dir "$HOME/.local/share/mitm/leafs" \
//     --gen-site-cert "$HOME/.local/share/mitm/gen-site-cert.sh" \
//     --mitm-hosts "youtube.com"
//
//   # MITM usando CA y habilitando hosts por hints/plugins
//   ./forward_proxy_mitm 127.0.0.1 3128 \
//     --ca-crt "$HOME/.local/share/mitm/root/ca.crt" \
//     --ca-key "$HOME/.local/share/mitm/root/ca.key"
//

#include "ProcessorManager.hpp"
#include "IProxyProcessor.hpp"

#include <boost/asio.hpp>
#include <boost/asio/ssl.hpp>
#include <boost/beast.hpp>
#include <boost/beast/ssl.hpp>
#include <boost/beast/http.hpp>
#include <boost/beast/version.hpp>

#include <openssl/ssl.h>
#include <openssl/pem.h>
#include <openssl/x509.h>
#include <openssl/evp.h>
#include <openssl/bio.h>

#include <string>
#include <string_view>
#include <vector>
#include <unordered_map>
#include <optional>
#include <regex>
#include <iostream>
#include <fstream>
#include <filesystem>
#include <thread>
#include <limits>
#include <cctype>
#include <atomic>
#include <cstdlib>
#include <chrono>
#include <algorithm>

namespace asio  = boost::asio;
namespace ssl   = asio::ssl;
namespace beast = boost::beast;
namespace http  = beast::http;
using tcp = asio::ip::tcp;
using namespace std::literals;

// ---------------- Utils -----------------
static std::string to_lower(std::string s){ for(char &c: s) c = (char)std::tolower((unsigned char)c); return s; }

static bool valid_hostname(const std::string& h){
    if (h.size() < 1 || h.size() > 253) return false;
    static const std::regex rx(R"(^[A-Za-z0-9.-]+$)");
    if (!std::regex_match(h, rx)) return false;
    if (h.front()=='.' || h.back()=='.') return false;
    return true;
}

static std::optional<std::pair<std::string,std::string>>
read_file_pair(const std::string& crt, const std::string& key){
    std::ifstream fc(crt), fk(key);
    if(!fc.good() || !fk.good()) return std::nullopt;
    std::string c((std::istreambuf_iterator<char>(fc)), {});
    std::string k((std::istreambuf_iterator<char>(fk)), {});
    return {{c,k}};
}

static void set_deadline(beast::tcp_stream& s, int seconds){
    if (seconds > 0) s.expires_after(std::chrono::seconds(seconds));
}

// --------------- CertManager ----------------
struct CertManager {
    enum class Mode { None, Script, InternalCA };

    Mode mode = Mode::None;
    std::string leaf_dir;          // dónde guardar hojas host.crt/host.key
    std::string gen_script;        // si Mode::Script
    std::string ca_crt;            // si Mode::InternalCA (ruta a CA)
    std::string ca_key;            // si Mode::InternalCA (ruta a key)
    int timeout_sec = 20;

    bool available() const { return mode != Mode::None; }

    std::optional<std::pair<std::string,std::string>> get_or_create(const std::string& host){
        if (!available()) return std::nullopt;
        if (!valid_hostname(host)) return std::nullopt;

        std::filesystem::create_directories(leaf_dir);
        auto crt = leaf_dir + "/" + host + ".crt";
        auto key = leaf_dir + "/" + host + ".key";

        if (auto p = read_file_pair(crt, key)) return p;

        if (mode == Mode::Script) {
            if (gen_script.empty()) return std::nullopt;
            std::string cmd = gen_script + " " + host;
            std::ignore = std::system(cmd.c_str());
            return read_file_pair(crt, key);
        }

        if (mode == Mode::InternalCA) {
            std::string key_cmd =
                "openssl genrsa -out '" + key + "' 2048 >/dev/null 2>&1 && chmod 600 '" + key + "'";
            if (std::system(key_cmd.c_str()) != 0) return std::nullopt;

            std::string csr = leaf_dir + "/" + host + ".csr";
            std::string cfg = leaf_dir + "/" + host + ".cnf";

            {
                std::ofstream f(cfg);
                f << "[req]\n"
                  << "distinguished_name=dn\n"
                  << "req_extensions=ext\n"
                  << "[dn]\n"
                  << "[ext]\n"
                  << "subjectAltName=DNS:" << host << "\n";
            }

            std::string csr_cmd =
                "openssl req -new -key '" + key + "' -out '" + csr + "' -subj '/CN=" + host + "' "
                "-config '" + cfg + "' >/dev/null 2>&1";
            if (std::system(csr_cmd.c_str()) != 0) return std::nullopt;

            std::string sign_cmd =
                "openssl x509 -req -in '" + csr + "' -CA '" + ca_crt + "' -CAkey '" + ca_key + "' "
                "-CAcreateserial -out '" + crt + "' -days 365 -sha256 "
                "-extfile <(printf \"subjectAltName=DNS:" + host + "\\n"
                "basicConstraints=CA:FALSE\\n"
                "authorityKeyIdentifier=keyid,issuer\\n"
                "keyUsage=digitalSignature,keyEncipherment\\n"
                "extendedKeyUsage=serverAuth\\n\") 2>/dev/null";
#ifdef __linux__
            std::string full = "bash -lc \"" + sign_cmd + "\"";
#else
            std::string full = "sh -lc \"" + sign_cmd + "\"";
#endif
            if (std::system(full.c_str()) != 0) return std::nullopt;

            std::filesystem::remove(csr);
            std::filesystem::remove(cfg);
            return read_file_pair(crt, key);
        }

        return std::nullopt;
    }
};

// --------------- helpers upstream (reenviar BODY) ----------------
static http::response<http::vector_body<unsigned char>>
fetch_upstream_tls(const std::string& host,
                   const std::string& target,
                   const http::request<http::string_body>& client_req,
                   int timeout_sec)
{
    asio::io_context ioc;
    ssl::context ctx(ssl::context::tls_client);
    ::SSL_CTX_set_min_proto_version(ctx.native_handle(), TLS1_2_VERSION);
#if defined(TLS1_3_VERSION)
    ::SSL_CTX_set_max_proto_version(ctx.native_handle(), TLS1_3_VERSION);
#endif

    tcp::resolver resolver(ioc);
    auto results = resolver.resolve(host, "443");
    beast::ssl_stream<beast::tcp_stream> stream(ioc, ctx);

    set_deadline(beast::get_lowest_layer(stream), timeout_sec);

    if (!SSL_set_tlsext_host_name(stream.native_handle(), host.c_str()))
        throw std::runtime_error("SNI set failed");

    beast::get_lowest_layer(stream).connect(results);
    stream.handshake(ssl::stream_base::client);

    set_deadline(beast::get_lowest_layer(stream), timeout_sec);

    http::request<http::string_body> req{client_req.method(), target, 11};

    for (auto const& h : client_req) {
        std::string n = to_lower(std::string(h.name_string()));
        if (n == "host" || n == "connection" || n == "proxy-connection" ||
            n == "proxy-authorization" || n == "proxy-authenticate" ||
            n == "transfer-encoding" || n == "content-length")
            continue;
        req.set(std::string(h.name_string()), h.value());
    }
    req.set(http::field::host, host);
    req.set(http::field::connection, "close");
    req.set(http::field::accept_encoding, "identity");

    if (client_req.method() != http::verb::get && client_req.method() != http::verb::head) {
        req.body() = client_req.body();
    }
    req.prepare_payload();

    http::write(stream, req);

    beast::flat_buffer buffer;
    http::response_parser<http::vector_body<unsigned char>> parser;
    parser.header_limit(1024*1024);
    parser.body_limit((std::numeric_limits<std::uint64_t>::max)());
    if (client_req.method()==http::verb::head) parser.skip(true);

    http::read(stream, buffer, parser);
    auto res = parser.release();

    beast::error_code ec;
    stream.shutdown(ec);
    return res;
}

static http::response<http::vector_body<unsigned char>>
fetch_upstream_http(const std::string& host,
                    const std::string& target,
                    const http::request<http::string_body>& client_req,
                    int timeout_sec)
{
    asio::io_context ioc;
    tcp::resolver resolver(ioc);
    auto results = resolver.resolve(host, "80");
    beast::tcp_stream stream(ioc);

    set_deadline(stream, timeout_sec);

    stream.connect(results);

    set_deadline(stream, timeout_sec);

    http::request<http::string_body> req{client_req.method(), target, 11};

    for (auto const& h : client_req) {
        std::string n = to_lower(std::string(h.name_string()));
        if (n == "host" || n == "connection" || n == "proxy-connection" ||
            n == "proxy-authorization" || n == "proxy-authenticate" ||
            n == "transfer-encoding" || n == "content-length")
            continue;
        req.set(std::string(h.name_string()), h.value());
    }
    req.set(http::field::host, host);
    req.set(http::field::connection, "close");
    req.set(http::field::accept_encoding, "identity");

    if (client_req.method() != http::verb::get && client_req.method() != http::verb::head) {
        req.body() = client_req.body();
    }
    req.prepare_payload();

    http::write(stream, req);

    beast::flat_buffer buffer;
    http::response_parser<http::vector_body<unsigned char>> parser;
    parser.header_limit(1024*1024);
    parser.body_limit((std::numeric_limits<std::uint64_t>::max)());
    if (client_req.method()==http::verb::head) parser.skip(true);

    http::read(stream, buffer, parser);
    auto res = parser.release();

    beast::error_code ec;
    stream.socket().shutdown(tcp::socket::shutdown_both, ec);
    return res;
}

// ---- util para admin_list: construir cabecera con la lista de plugins
static std::string build_processors_header(const ProcessorManager& pm){
    std::string out;
    for (auto& p : pm.list()){
        out += p.name; out += '|';
        out += p.file; out += '|';
        out += p.hint; out += '\n';
    }
    return out;
}

// ---- Túnel TCP (para CONNECT en modo passthrough)
static void tcp_bidirectional_tunnel(beast::tcp_stream& down, beast::tcp_stream& up, int timeout_sec){
    auto pump = [timeout_sec](beast::tcp_stream& src, beast::tcp_stream& dst){
        std::array<char, 8192> buf;
        beast::error_code ec_r, ec_w;
        for(;;){
            set_deadline(src, timeout_sec);
            std::size_t n = src.read_some(asio::buffer(buf), ec_r);
            if (ec_r) break;
            set_deadline(dst, timeout_sec);
            asio::write(dst, asio::buffer(buf.data(), n), ec_w);
            if (ec_w) break;
        }
        beast::error_code ec_shutdown;
        dst.socket().shutdown(tcp::socket::shutdown_send, ec_shutdown);
    };

    std::thread t1(pump, std::ref(down), std::ref(up));
    std::thread t2(pump, std::ref(up),   std::ref(down));
    t1.join(); t2.join();
}

// --------------- Proxy core ----------------
struct Proxy {
    asio::io_context ioc;
    tcp::acceptor acc;
    CertManager certs;
    ProcessorManager plugins;

    // Límite de concurrencia (protege PCs viejas)
    static inline std::atomic<int> in_flight{0};
    static constexpr int MAX_IN_FLIGHT = 64;
    int timeout_sec = 20;

    // MITM selectivo: lista de hosts explícita (lowercase)
    std::vector<std::string> mitm_hosts;

    Proxy(const std::string& bind_ip, unsigned short port, CertManager c, int timeout, std::vector<std::string> mh)
        : acc(ioc, {asio::ip::make_address(bind_ip), port})
        , certs(std::move(c))
        , plugins()
        , timeout_sec(timeout)
        , mitm_hosts(std::move(mh))
    {
        int n = plugins.load_dir("plugins", /*abi=*/1);
        std::cerr << "[proxy] plugins cargados: " << n << "\n";
        std::cerr << "[proxy] modo global_cert=" << (certs.available() ? "SI" : "NO") << "\n";
        if (!mitm_hosts.empty()) {
            std::cerr << "[proxy] mitm-hosts: ";
            for (auto &h: mitm_hosts) std::cerr << h << " ";
            std::cerr << "\n";
        }
    }

    // Decide si para este host se debe realizar MITM
    bool should_mitm_for_host(const std::string& host) const {
        if (!certs.available()) return false;
        std::string hl = to_lower(host);

        auto match_pattern = [&](const std::string& raw_hint)->bool{
            if (raw_hint.empty()) return false;
            std::string hintl = to_lower(raw_hint);

            // Si hay '*' tratamos como wildcard/glob -> convertir a regex
            if (hintl.find('*') != std::string::npos) {
                // escapamos los metacaracteres de regex salvo '*'
                std::string rx;
                rx.reserve(hintl.size()*2);
                for (char c: hintl) {
                    if (c == '*') { rx += ".*"; continue; }
                    // escapar si es metacaracter regex
                    if (c=='.' || c=='^' || c=='$' || c=='+' || c=='?' ||
                        c=='(' || c==')' || c=='[' || c==']' || c=='{' || c=='}' || c=='|' || c=='\\') {
                        rx.push_back('\\');
                    }
                    rx.push_back(c);
                }
                try {
                    std::regex re(rx, std::regex::icase);
                    return std::regex_search(hl, re);
                } catch (...) {
                    // si regex falla, caemos al fallback substring
                    return hl.find(hintl) != std::string::npos;
                }
            }

            // Si no hay '*', hacemos chequeos simples:
            if (hl == hintl) return true;
            // endswith: e.g. "www.youtube.com" endswith ".youtube.com"
            if (hl.size() > hintl.size() && hl.substr(hl.size()-hintl.size()-1) == ("." + hintl)) return true;
            // fallback substring (p.ej. "google" en "www.google.com")
            if (hl.find(hintl) != std::string::npos) return true;
            return false;
        };

        // 1) Lista explícita
        for (auto const& h : mitm_hosts) {
            if (match_pattern(h)) return true;
        }

        // 2) Hints de plugins (processor_match_hint())
        auto info = plugins.list();
        for (auto const& p : info) {
            if (p.hint.empty()) continue;
            if (match_pattern(p.hint)) return true;
        }
        return false;
    }


    void run(){
        for(;;){
            tcp::socket sock(ioc);
            acc.accept(sock);

            if (in_flight.load() >= MAX_IN_FLIGHT) {
                beast::tcp_stream s(std::move(sock));
                http::response<http::string_body> res{http::status::service_unavailable, 11};
                res.set(http::field::content_type, "text/plain; charset=utf-8");
                res.set(http::field::connection, "close");
                res.body() = "Proxy capacity limit reached";
                res.prepare_payload();
                http::write(s, res);
                beast::error_code ec; s.socket().shutdown(tcp::socket::shutdown_both, ec);
                continue;
            }

            in_flight.fetch_add(1);
            std::thread([this, sk=std::move(sock)]() mutable {
                this->handle_client(std::move(sk));
                in_flight.fetch_sub(1);
            }).detach();
        }
    }

    static void write_and_close_tls(beast::ssl_stream<beast::tcp_stream>& client_ssl,
                                    http::response<http::string_body>& res)
    {
        res.set(http::field::connection, "close");
        http::write(client_ssl, res);
        beast::error_code ec2;
        client_ssl.shutdown(ec2);
        if (ec2 == ssl::error::stream_truncated || ec2 == asio::error::eof) ec2 = {};
    }

    void handle_client(tcp::socket sock){
        try {
            beast::tcp_stream stream(std::move(sock));
            set_deadline(stream, timeout_sec);

            beast::flat_buffer buffer;
            http::request<http::string_body> preq;
            http::read(stream, buffer, preq);

            if (preq.method() == http::verb::connect) {
                // CONNECT host:port
                auto target = std::string(preq.target());
                auto pos = target.find(':');
                std::string host = (pos==std::string::npos) ? target : target.substr(0,pos);
                std::string port = (pos==std::string::npos) ? "443" : target.substr(pos+1);

                if (!valid_hostname(host)) return;

                // 200 Established (ambos modos)
                std::string resp =
                    "HTTP/1.1 200 Connection Established\r\n"
                    "Proxy-Agent: cpp-proxy/1.1\r\n"
                    "\r\n";
                {
                    boost::system::error_code ecw;
                    asio::write(stream, asio::buffer(resp), ecw);
                }

                // Decide MITM selectivo
                bool do_mitm = should_mitm_for_host(host);

                // PASSTHROUGH (túnel TCP)
                if (!do_mitm) {
                    asio::io_context ioc2;
                    tcp::resolver resolver(ioc2);
                    auto results = resolver.resolve(host, port);
                    beast::tcp_stream upstream(ioc2);
                    set_deadline(upstream, timeout_sec);
                    upstream.connect(results);

                    beast::tcp_stream downstream(std::move(stream));
                    tcp_bidirectional_tunnel(downstream, upstream, timeout_sec);
                    return;
                }

                // ---- MODO MITM para este host ----
                ssl::context srv_ctx(ssl::context::tls_server);
                ::SSL_CTX_set_min_proto_version(srv_ctx.native_handle(), TLS1_2_VERSION);
            #if defined(TLS1_3_VERSION)
                ::SSL_CTX_set_max_proto_version(srv_ctx.native_handle(), TLS1_3_VERSION);
            #endif

                auto certpair = certs.get_or_create(host);
                if (!certpair) {
                    // Falla generación -> fallback seguro a túnel
                    asio::io_context ioc2;
                    tcp::resolver resolver(ioc2);
                    auto results = resolver.resolve(host, port);
                    beast::tcp_stream upstream(ioc2);
                    set_deadline(upstream, timeout_sec);
                    upstream.connect(results);
                    beast::tcp_stream downstream(std::move(stream));
                    tcp_bidirectional_tunnel(downstream, upstream, timeout_sec);
                    return;
                }

                BIO* cbio = BIO_new_mem_buf(certpair->first.data(), (int)certpair->first.size());
                X509* x   = PEM_read_bio_X509(cbio, NULL, 0, NULL); BIO_free(cbio);
                BIO* kbio = BIO_new_mem_buf(certpair->second.data(), (int)certpair->second.size());
                EVP_PKEY* pk = PEM_read_bio_PrivateKey(kbio, NULL, 0, NULL); BIO_free(kbio);
                if (!x || !pk){ if(x) X509_free(x); if(pk) EVP_PKEY_free(pk); return; }
                SSL_CTX_use_certificate(srv_ctx.native_handle(), x);
                SSL_CTX_use_PrivateKey(srv_ctx.native_handle(), pk);
                X509_free(x); EVP_PKEY_free(pk);

                beast::ssl_stream<beast::tcp_stream> client_ssl(std::move(stream), srv_ctx);
                client_ssl.handshake(ssl::stream_base::server);

                // Leer la request HTTPS del cliente (ya desencriptada)
                beast::flat_buffer cbuf;
                http::request<http::string_body> creq;
                http::read(client_ssl, cbuf, creq);

                std::cerr << "[HTTPS] host=" << host
                          << " method=" << std::string(creq.method_string())
                          << " target=" << creq.target() << "\n";

                // Inyectar cabecera para admin_list y despachar plugins
                auto req_for_plugins = creq;
                req_for_plugins.set("X-Proxy-Processors", build_processors_header(plugins));

                RequestCtx ctx{host, req_for_plugins};
                http::response<http::string_body> plugin_res;
                if (plugins.dispatch(ctx, plugin_res)){
                    write_and_close_tls(client_ssl, plugin_res);
                    return;
                }

                // Passthrough upstream (MITM)
                auto up = fetch_upstream_tls(host, std::string(creq.target()), creq, timeout_sec);

                http::response<http::string_body> res{up.result(), up.version()};
                for (auto const& f : up) res.set(f.name_string(), f.value());
                res.set(http::field::connection, "close");
                res.body() = std::string(up.body().begin(), up.body().end());
                res.prepare_payload();

                write_and_close_tls(client_ssl, res);
                return;

            } else {
                // ----- Rama HTTP (cliente nos habló en claro) -----
                std::string target = std::string(preq.target());

                std::string scheme, hostport, path;

                // origin-form
                if (!target.empty() && target[0] == '/') {
                    auto h = preq.find(http::field::host);
                    if (h == preq.end()) {
                        http::response<http::string_body> res{http::status::bad_request, 11};
                        res.set(http::field::content_type, "text/plain");
                        res.body() = "Proxy: missing Host header";
                        res.prepare_payload();
                        http::write(stream, res);
                        return;
                    }
                    scheme   = "http";
                    hostport = std::string(h->value());
                    path     = target;
                } else {
                    // absolute-form
                    std::smatch m;
                    static const std::regex rx(R"(^([a-zA-Z]+)://([^/]+)(/.*)?$)");
                    if (!std::regex_match(target, m, rx)) {
                        http::response<http::string_body> res{http::status::bad_request, 11};
                        res.set(http::field::content_type, "text/plain");
                        res.body() = "Proxy: absolute-form expected";
                        res.prepare_payload();
                        http::write(stream, res);
                        return;
                    }
                    scheme   = to_lower(m[1]);         // "http" / "https"
                    hostport = m[2];
                    path     = m[3].str().empty()? "/" : m[3].str();
                }

                std::string host = hostport; std::string port = (scheme=="https" ? "443" : "80");
                auto p = hostport.find(':'); if (p!=std::string::npos){ host=hostport.substr(0,p); port=hostport.substr(p+1); }

                // Inyectar cabecera de lista de plugins y probar dispatch
                auto req_for_plugins = preq;
                req_for_plugins.set("X-Proxy-Processors", build_processors_header(plugins));

                RequestCtx ctx{host, req_for_plugins};
                http::response<http::string_body> plugin_res;
                if (plugins.dispatch(ctx, plugin_res)){
                    http::write(stream, plugin_res);
                    beast::error_code ec;
                    stream.socket().shutdown(tcp::socket::shutdown_both, ec);
                    return;
                }

                // Passthrough
                http::response<http::vector_body<unsigned char>> up;
                if (scheme == "http")       up = fetch_upstream_http(host, path, preq, timeout_sec);
                else if (scheme == "https") up = fetch_upstream_tls (host, path, preq, timeout_sec);
                else {
                    http::response<http::string_body> res{http::status::bad_request, 11};
                    res.set(http::field::content_type, "text/plain");
                    res.body() = "Unsupported scheme";
                    res.prepare_payload();
                    http::write(stream, res);
                    return;
                }

                up.set(http::field::connection, "close");
                http::write(stream, up);
                beast::error_code ec;
                stream.socket().shutdown(tcp::socket::shutdown_both, ec);
                return;
            }
        } catch (std::exception const& e) {
            std::cerr << "client error: " << e.what() << "\n";
        }
    }
};

// --- CLI parsing sencillo ---
struct Args {
    std::string bind_ip = "127.0.0.1";
    unsigned short port = 3128;

    // Modo MITM (uno de los dos mecanismos)
    std::string ca_crt;
    std::string ca_key;
    std::string leaf_dir;

    std::string gen_script;

    // MITM selectivo: lista coma-separada
    std::string mitm_hosts_csv;

    int timeout_sec = 20;
};

static void print_usage(const char* argv0){
    std::cerr <<
      "Uso:\n"
      "  " << argv0 << " <bind_ip> <port> [opciones]\n\n"
      "Opciones:\n"
      "  --ca-crt <file>         Ruta a CA cert (activa MITM interno si se combina con --ca-key).\n"
      "  --ca-key <file>         Ruta a CA key (activa MITM interno si se combina con --ca-crt).\n"
      "  --leaf-dir <dir>        Directorio donde guardar hojas firmadas por host (default: $HOME/.local/share/mitm/leafs).\n"
      "  --gen-site-cert <file>  Script externo para generar hojas (requiere --leaf-dir) [alternativa al par CA].\n"
      "  --mitm-hosts <csv>      Lista coma-separada de hosts para MITM (ej: youtube.com,example.com)\n"
      "  --timeout <sec>         Timeout de red (default: 20).\n\n"
      "Sin CA/Script => modo PASSTHROUGH (sin MITM, TLS end-to-end).\n";
}

static std::vector<std::string> split_trim_lower(const std::string& csv){
    std::vector<std::string> out;
    size_t i=0;
    while (i < csv.size()) {
        size_t j = csv.find(',', i);
        auto piece = csv.substr(i, j==std::string::npos ? csv.size()-i : j-i);
        // trim
        size_t b = piece.find_first_not_of(" \t\n\r");
        size_t e = piece.find_last_not_of(" \t\n\r");
        if (b != std::string::npos && e != std::string::npos) {
            std::string s = piece.substr(b, e-b+1);
            out.push_back(to_lower(s));
        }
        if (j==std::string::npos) break;
        i = j+1;
    }
    return out;
}

static Args parse_args(int argc, char** argv){
    if (argc < 3) { print_usage(argv[0]); std::exit(1); }
    Args a;
    a.bind_ip = argv[1];
    a.port = static_cast<unsigned short>(std::stoi(argv[2]));

    const char* home = std::getenv("HOME");
    if (home) a.leaf_dir = std::string(home) + "/.local/share/mitm/leafs";

    for (int i=3; i<argc; ){
        std::string k = argv[i];
        auto need = [&](int n){ if (i+n>=argc){ print_usage(argv[0]); std::exit(1);} return std::string(argv[i+1]); };
        if (k == "--ca-crt")       { a.ca_crt = need(1); i += 2; }
        else if (k == "--ca-key")  { a.ca_key = need(1); i += 2; }
        else if (k == "--leaf-dir"){ a.leaf_dir = need(1); i += 2; }
        else if (k == "--gen-site-cert"){ a.gen_script = need(1); i += 2; }
        else if (k == "--mitm-hosts"){ a.mitm_hosts_csv = need(1); i += 2; }
        else if (k == "--timeout") { a.timeout_sec = std::stoi(need(1)); i += 2; }
        else { print_usage(argv[0]); std::exit(1); }
    }
    return a;
}

int main(int argc, char** argv){
    Args args = parse_args(argc, argv);

    CertManager cm;
    if (!args.gen_script.empty() && !args.leaf_dir.empty()) {
        cm.mode = CertManager::Mode::Script;
        cm.leaf_dir = args.leaf_dir;
        cm.gen_script = args.gen_script;
        cm.timeout_sec = args.timeout_sec;
    } else if (!args.ca_crt.empty() && !args.ca_key.empty()) {
        cm.mode = CertManager::Mode::InternalCA;
        cm.leaf_dir = args.leaf_dir;
        cm.ca_crt = args.ca_crt;
        cm.ca_key = args.ca_key;
        cm.timeout_sec = args.timeout_sec;
    } else {
        cm.mode = CertManager::Mode::None; // PASSTHROUGH
        cm.timeout_sec = args.timeout_sec;
    }

    auto mitm_hosts = split_trim_lower(args.mitm_hosts_csv);

    try{
        Proxy px(args.bind_ip, args.port, cm, args.timeout_sec, std::move(mitm_hosts));
        std::cout << "Forward proxy escuchando en " << args.bind_ip << ":" << args.port
                  << " (" << (cm.available() ? "MITM-capable" : "PASSTHROUGH") << ")\n";
        px.run();
    } catch(std::exception const& e){
        std::cerr << "fatal: " << e.what() << "\n";
        return 2;
    }
    return 0;
}
