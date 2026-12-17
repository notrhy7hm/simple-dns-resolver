#include <arpa/inet.h>
#include <resolv.h>

#include <algorithm>
#include <cstdlib>
#include <string>
#include <vector>

using Bytes = std::vector<unsigned char>;

extern "C" int __wrap_res_nsend(res_state state, const unsigned char* query,
                                int size, unsigned char* answer, int capacity) {
    auto server = state->nsaddr_list[0];
    if (server.sin_addr.s_addr != htonl(INADDR_LOOPBACK) ||
        ntohs(server.sin_port) != 5353 || size < 17 || !(query[2] & 1) ||
        ns_get16(query + 4) != 1 || ns_get16(query + size - 2) != ns_c_in)
        std::abort();

    char domain[NS_MAXDNAME];
    if (ns_name_uncompress(query, query + size, query + 12, domain, sizeof domain)
        != size - 16) std::abort();
    std::string name(domain);
    int type = ns_get16(query + size - 4);
    Bytes packet(query, query + size);
    packet[2] = 0x81;
    packet[3] = 0x80;
    auto record = [&](int code, Bytes data, int owner = 12) {
        ++packet[7];
        packet.insert(packet.end(), {0xc0, static_cast<unsigned char>(owner),
            0, static_cast<unsigned char>(code), 0, 1, 0, 0, 0, 60,
            0, static_cast<unsigned char>(data.size())});
        packet.insert(packet.end(), data.begin(), data.end());
    };
    Bytes alias{5, 'a', 'l', 'i', 'a', 's', 0xc0, 12};
    if (name == "missing.test") packet[3] |= 3;
    else if (name == "truncated.test") packet[2] |= 2;
    else if (name == "malformed.test") record(ns_t_a, {1, 2});
    else if (name == "example.test") {
        switch (type) {
        case ns_t_a:
            record(ns_t_cname, alias);
            record(type, {192, 0, 2, 1}, size + 12);
            break;
        case ns_t_aaaa:
            record(type, {0x20, 1, 0xd, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1});
            break;
        case ns_t_txt:
            record(type, {3, 'f', 'o', 'o', 3, 'b', 'a', 'r'});
            break;
        case ns_t_mx:
            alias.insert(alias.begin(), {0, 10});
            record(type, alias);
            break;
        default:
            record(type, alias);
        }
    } else if (name != "empty.test") std::abort();
    if (static_cast<int>(packet.size()) > capacity) std::abort();
    std::copy(packet.begin(), packet.end(), answer);
    return packet.size();
}
