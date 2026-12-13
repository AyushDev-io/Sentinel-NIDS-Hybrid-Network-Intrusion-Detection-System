#include "pcap_reader.hpp"

#include <algorithm>
#include <cstdio>
#include <cstring>
#include <fstream>

namespace nids {
namespace {

constexpr uint32_t kMaxSafePacketBytes = 1024 * 1024;  // Cap allocation against corrupt incl_len

uint16_t swap_u16(uint16_t v) {
    return static_cast<uint16_t>((v >> 8) | (v << 8));
}

uint32_t swap_u32(uint32_t v) {
    return ((v & 0x000000FFu) << 24) | ((v & 0x0000FF00u) << 8) |
           ((v & 0x00FF0000u) >> 8) | ((v & 0xFF000000u) >> 24);
}

// Read big-endian (network byte order) integers safely from a packet buffer.
uint16_t be_u16(const uint8_t* p) {
    return static_cast<uint16_t>((static_cast<uint16_t>(p[0]) << 8) | p[1]);
}

std::string format_ipv4(const uint8_t* ip) {
    char buf[16];
    std::snprintf(buf, sizeof(buf), "%u.%u.%u.%u", ip[0], ip[1], ip[2], ip[3]);
    return std::string(buf);
}

std::string format_ipv6(const uint8_t* ip) {
    char buf[40];
    std::snprintf(buf, sizeof(buf),
                  "%x:%x:%x:%x:%x:%x:%x:%x",
                  be_u16(ip + 0), be_u16(ip + 2), be_u16(ip + 4), be_u16(ip + 6),
                  be_u16(ip + 8), be_u16(ip + 10), be_u16(ip + 12), be_u16(ip + 14));
    return std::string(buf);
}

// Map IP protocol number to a readable name; populate ports for TCP/UDP if bytes allow.
void parse_transport(uint8_t ip_proto, const uint8_t* data, size_t len, PacketRecord& rec) {
    switch (ip_proto) {
        case 6:  // TCP
            rec.protocol = "TCP";
            if (len >= 4) {
                rec.src_port = be_u16(data);
                rec.dst_port = be_u16(data + 2);
            }
            if (len >= 14) {
                rec.tcp_flags = static_cast<uint8_t>(data[13] & 0x3Fu);
                rec.has_tcp_flags = true;
            }
            if (len < 20) rec.truncated = true;
            break;
        case 17:  // UDP
            rec.protocol = "UDP";
            if (len >= 4) {
                rec.src_port = be_u16(data);
                rec.dst_port = be_u16(data + 2);
            }
            if (len < 8) rec.truncated = true;
            break;
        case 1:   // ICMPv4
        case 58:  // ICMPv6
            rec.protocol = "ICMP";
            if (len < 4) rec.truncated = true;
            break;
        default:
            rec.protocol = "OTHER";
            break;
    }
}

void parse_ipv4(const uint8_t* data, size_t len, PacketRecord& rec) {
    if (len < 20) {
        rec.truncated = true;
        return;
    }
    uint8_t version = static_cast<uint8_t>(data[0] >> 4);
    uint8_t ihl_bytes = static_cast<uint8_t>((data[0] & 0x0F) * 4);
    if (version != 4 || ihl_bytes < 20 || ihl_bytes > len) {
        rec.truncated = true;
        return;
    }

    rec.src_ip = format_ipv4(data + 12);
    rec.dst_ip = format_ipv4(data + 16);

    uint8_t ip_proto = data[9];
    uint16_t frag_offset = static_cast<uint16_t>(be_u16(data + 6) & 0x1FFFu);

    // Non-first IP fragments do not carry transport headers; still record L3 protocol.
    if (frag_offset != 0) {
        if (ip_proto == 6) rec.protocol = "TCP";
        else if (ip_proto == 17) rec.protocol = "UDP";
        else if (ip_proto == 1) rec.protocol = "ICMP";
        else rec.protocol = "OTHER";
        return;
    }

    parse_transport(ip_proto, data + ihl_bytes, len - ihl_bytes, rec);
}

void parse_ipv6(const uint8_t* data, size_t len, PacketRecord& rec) {
    if (len < 40 || (data[0] >> 4) != 6) {
        rec.truncated = true;
        return;
    }
    rec.src_ip = format_ipv6(data + 8);
    rec.dst_ip = format_ipv6(data + 24);
    parse_transport(data[6], data + 40, len - 40, rec);
}

void parse_packet_bytes(uint32_t link_type, const uint8_t* data, size_t len, PacketRecord& rec) {
    if (link_type == 1) {  // LINKTYPE_ETHERNET
        if (len < 14) {
            rec.truncated = true;
            return;
        }
        size_t offset = 12;
        uint16_t ethertype = be_u16(data + offset);
        offset += 2;

        // Handle single 802.1Q VLAN tag (EtherType 0x8100).
        if (ethertype == 0x8100) {
            if (len < offset + 4) {
                rec.truncated = true;
                return;
            }
            ethertype = be_u16(data + offset + 2);
            offset += 4;
        }

        if (ethertype == 0x0800) {
            parse_ipv4(data + offset, len - offset, rec);
        } else if (ethertype == 0x86DD) {
            parse_ipv6(data + offset, len - offset, rec);
        } else if (ethertype == 0x0806) {
            rec.protocol = "ARP";
        } else {
            rec.protocol = "OTHER";
        }
    } else if (link_type == 101 || link_type == 12) {  // LINKTYPE_RAW (IPv4/IPv6)
        if (len == 0) {
            rec.truncated = true;
            return;
        }
        uint8_t version = static_cast<uint8_t>(data[0] >> 4);
        if (version == 4) parse_ipv4(data, len, rec);
        else if (version == 6) parse_ipv6(data, len, rec);
        else rec.protocol = "OTHER";
    } else {
        rec.protocol = "OTHER";
    }
}

#pragma pack(push, 1)
struct PcapGlobalHeader {
    uint32_t magic_number;
    uint16_t version_major;
    uint16_t version_minor;
    int32_t thiszone;
    uint32_t sigfigs;
    uint32_t snaplen;
    uint32_t network;
};

struct PcapPacketHeader {
    uint32_t ts_sec;
    uint32_t ts_subsec;
    uint32_t incl_len;
    uint32_t orig_len;
};
#pragma pack(pop)

}  // namespace

bool read_pcap_file(const std::string& path, PcapReadResult& result, std::string& error_msg) {
    result = PcapReadResult{};

    std::ifstream file(path, std::ios::binary);
    if (!file.is_open()) {
        error_msg = "Failed to open PCAP file: " + path;
        return false;
    }

    PcapGlobalHeader gh{};
    if (!file.read(reinterpret_cast<char*>(&gh), sizeof(gh))) {
        error_msg = "Invalid or empty file: missing 24-byte PCAP global header.";
        return false;
    }

    bool swap_endian = false;
    bool nano_ts = false;

    // Identify endianness and timestamp resolution from the PCAP magic number.
    switch (gh.magic_number) {
        case 0xa1b2c3d4u: swap_endian = false; nano_ts = false; break;
        case 0xd4c3b2a1u: swap_endian = true;  nano_ts = false; break;
        case 0xa1b23c4du: swap_endian = false; nano_ts = true;  break;
        case 0x4d3cb2a1u: swap_endian = true;  nano_ts = true;  break;
        case 0x0a0d0d0au:
            error_msg = "Unsupported format: PCAPNG is not supported; please provide a classic .pcap file.";
            return false;
        default:
            error_msg = "Unsupported or corrupted file: invalid PCAP magic number.";
            return false;
    }

    auto fix_u32 = [swap_endian](uint32_t v) { return swap_endian ? swap_u32(v) : v; };
    auto fix_u16 = [swap_endian](uint16_t v) { return swap_endian ? swap_u16(v) : v; };

    uint16_t ver_maj = fix_u16(gh.version_major);
    uint16_t ver_min = fix_u16(gh.version_minor);
    if (ver_maj != 2 || ver_min != 4) {
        error_msg = "Unsupported PCAP version (expected 2.4).";
        return false;
    }

    result.link_type = fix_u32(gh.network);

    std::vector<uint8_t> buffer;
    uint64_t pkt_index = 0;

    while (true) {
        PcapPacketHeader ph{};
        file.read(reinterpret_cast<char*>(&ph), sizeof(ph));
        std::streamsize header_read = file.gcount();

        if (header_read == 0) {
            break;  // Clean EOF
        }
        if (header_read < static_cast<std::streamsize>(sizeof(ph))) {
            result.truncated_eof = true;
            break;
        }

        uint32_t ts_sec = fix_u32(ph.ts_sec);
        uint32_t ts_sub = fix_u32(ph.ts_subsec);
        uint32_t incl_len = fix_u32(ph.incl_len);
        uint32_t orig_len = fix_u32(ph.orig_len);

        if (incl_len > kMaxSafePacketBytes) {
            error_msg = "Corrupted packet header: captured length exceeds safety limit.";
            return false;
        }

        buffer.resize(incl_len);
        if (incl_len > 0) {
            file.read(reinterpret_cast<char*>(buffer.data()), static_cast<std::streamsize>(incl_len));
            std::streamsize body_read = file.gcount();
            if (body_read < static_cast<std::streamsize>(incl_len)) {
                // Parse whatever bytes were actually read, flag truncation, then stop.
                result.truncated_eof = true;
                buffer.resize(static_cast<size_t>(std::max<std::streamsize>(0, body_read)));
            }
        }

        ++pkt_index;
        PacketRecord rec;
        rec.index = pkt_index;
        double sub_divisor = nano_ts ? 1e9 : 1e6;
        rec.timestamp = static_cast<double>(ts_sec) + static_cast<double>(ts_sub) / sub_divisor;
        rec.packet_size = orig_len;
        rec.captured_size = static_cast<uint32_t>(buffer.size());
        if (rec.captured_size < incl_len || incl_len < orig_len) {
            rec.truncated = true;
        }

        parse_packet_bytes(result.link_type, buffer.data(), buffer.size(), rec);
        result.packets.push_back(std::move(rec));

        if (result.truncated_eof) {
            break;
        }
    }

    return true;
}

}  // namespace nids
