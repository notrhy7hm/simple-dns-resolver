#include <arpa/inet.h>
#include <arpa/nameser.h>
#include <resolv.h>

#include <array>
#include <cerrno>
#include <charconv>
#include <iostream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <system_error>
#include <vector>

namespace {
struct Type {
    const char* name;
    int code;
};
constexpr Type types[] = {{"A", ns_t_a}, {"AAAA", ns_t_aaaa}, {"CNAME", ns_t_cname},
                          {"MX", ns_t_mx}, {"NS", ns_t_ns}, {"TXT", ns_t_txt},
                          {"PTR", ns_t_ptr}};

int parse_type(std::string name) {
    for (char& c : name)
        if (c >= 'a' && c <= 'z') c -= 'a' - 'A';
    for (auto type : types)
        if (name == type.name) return type.code;
    throw std::invalid_argument("Неизвестный тип записи: " + name);
}

sockaddr_in parse_server(std::string value) {
    sockaddr_in server{};
    server.sin_family = AF_INET;
    unsigned port = 53;
    auto colon = value.find(':');
    if (colon != std::string::npos) {
        auto end = value.data() + value.size();
        auto result = std::from_chars(value.data() + colon + 1, end, port);
        if (result.ec != std::errc{} || result.ptr != end || port == 0 || port > 65535)
            throw std::invalid_argument("Некорректный порт DNS-сервера");
        value.resize(colon);
    }
    server.sin_port = htons(port);
    if (inet_pton(AF_INET, value.c_str(), &server.sin_addr) != 1)
        throw std::invalid_argument("Ожидается IPv4-адрес DNS-сервера");
    return server;
}

class Resolver {
    struct __res_state state{};

public:
    explicit Resolver(const char* server) {
        if (server) {
            state.nsaddr_list[0] = parse_server(server);
            state.nscount = 1;
            state.options = RES_INIT | RES_RECURSE;
            state.retrans = 2;
            state.retry = 2;
        } else if (res_ninit(&state) != 0) {
            throw std::runtime_error("Не удалось загрузить настройки DNS");
        }
    }
    ~Resolver() { res_nclose(&state); }
    Resolver(const Resolver&) = delete;
    Resolver& operator=(const Resolver&) = delete;

    std::vector<unsigned char> query(const char* domain, int type) {
        std::array<unsigned char, NS_PACKETSZ> request{};
        int size = res_nmkquery(&state, ns_o_query, domain, ns_c_in, type,
                                nullptr, 0, nullptr, request.data(), request.size());
        if (size < 0 || !*domain)
            throw std::invalid_argument("Некорректное доменное имя");

        std::vector<unsigned char> reply(NS_MAXMSG);
        int n = res_nsend(&state, request.data(), size, reply.data(), reply.size());
        if (n < 0) throw std::system_error(errno, std::generic_category(), "Запрос DNS");
        if (n > static_cast<int>(reply.size()))
            throw std::runtime_error("Слишком большой ответ DNS");
        reply.resize(n);
        return reply;
    }
};

void check(bool valid) {
    if (!valid) throw std::runtime_error("Повреждённый ответ DNS");
}

std::string format_data(const ns_msg& msg, const ns_rr& rr) {
    auto data = ns_rr_rdata(rr);
    int len = ns_rr_rdlen(rr);
    int type = ns_rr_type(rr);
    if (type == ns_t_a || type == ns_t_aaaa) {
        bool v4 = type == ns_t_a;
        check(len == (v4 ? 4 : 16));
        char address[INET6_ADDRSTRLEN];
        check(inet_ntop(v4 ? AF_INET : AF_INET6, data, address, sizeof address));
        return address;
    }
    std::string result;
    if (type == ns_t_txt) {
        check(len > 0);
        while (len > 0) {
            int count = *data++;
            --len;
            check(count <= len);
            len -= count;
            if (!result.empty()) result += ' ';
            result += '"';
            for (int i = 0; i < count; ++i) {
                unsigned char c = *data++;
                if (c == '"' || c == '\\') result += '\\';
                if (c < 32 || c >= 127) {
                    result += '\\';
                    result += std::to_string(1000 + c).substr(1);
                } else {
                    result += c;
                }
            }
            result += '"';
        }
        return result;
    }
    if (type == ns_t_mx) {
        check(len >= 3);
        result = std::to_string(ns_get16(data)) + " ";
        data += 2;
        len -= 2;
    }
    char name[NS_MAXDNAME];
    check(len > 0 && ns_name_uncompress(ns_msg_base(msg), ns_msg_end(msg),
                                        data, name, sizeof name) == len);
    return result + name;
}

void print_answer(std::vector<unsigned char> reply, int requested) {
    ns_msg msg{};
    check(ns_initparse(reply.data(), reply.size(), &msg) == 0);
    check(ns_msg_getflag(msg, ns_f_qr) && !ns_msg_getflag(msg, ns_f_tc));
    int code = ns_msg_getflag(msg, ns_f_rcode);
    constexpr const char* errors[] = {"NOERROR", "FORMERR", "SERVFAIL", "NXDOMAIN",
                                      "NOTIMP", "REFUSED"};
    if (code != ns_r_noerror)
        throw std::runtime_error(std::string("Ошибка DNS: ") +
                                 (code < 6 ? errors[code] : std::to_string(code)));

    bool found = false;
    std::string output;
    for (int i = 0; i < ns_msg_count(msg, ns_s_an); ++i) {
        ns_rr rr{};
        check(ns_parserr(&msg, ns_s_an, i, &rr) == 0);
        if (ns_rr_class(rr) != ns_c_in) continue;
        for (auto type : types) {
            if (type.code != ns_rr_type(rr)) continue;
            if (type.code != requested && type.code != ns_t_cname) continue;
            found |= type.code == requested;
            output += std::string(ns_rr_name(rr)) + "\t" + std::to_string(ns_rr_ttl(rr))
                      + "\tIN\t" + type.name + "\t" + format_data(msg, rr) + "\n";
        }
    }
    std::cout << output;
    if (!found) throw std::runtime_error("В ответе нет записей запрошенного типа");
}

constexpr auto usage = "dns-resolver ДОМЕН [A|AAAA|CNAME|MX|NS|TXT|PTR] [IPv4[:ПОРТ]]\n";
} // namespace

int main(int argc, char** argv) {
    if (argc == 2 && std::string_view(argv[1]) == "--help") {
        std::cout << usage;
        return 0;
    }
    try {
        if (argc < 2 || argc > 4) throw std::invalid_argument("Неверное число аргументов");
        int type = argc >= 3 ? parse_type(argv[2]) : ns_t_a;
        Resolver resolver(argc == 4 ? argv[3] : nullptr);
        print_answer(resolver.query(argv[1], type), type);
    } catch (const std::invalid_argument& e) {
        std::cerr << e.what() << '\n' << usage;
        return 2;
    } catch (const std::exception& e) {
        std::cerr << e.what() << '\n';
        return 1;
    }
}
