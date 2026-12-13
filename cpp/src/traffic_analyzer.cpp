#include "traffic_analyzer.hpp"

#include <algorithm>
#include <cstdio>
#include <fstream>
#include <iomanip>
#include <string_view>
#include <unordered_set>

namespace nids {
namespace {

std::string csv_escape(const std::string& field) {
    if (field.find_first_of(",\"\r\n") == std::string::npos) {
        return field;
    }
    std::string out = "\"";
    for (char c : field) {
        if (c == '"') out += "\"\"";
        else out += c;
    }
    out += "\"";
    return out;
}

std::string json_escape(const std::string& text) {
    std::string out;
    out.reserve(text.size());
    for (unsigned char c : text) {
        switch (c) {
            case '"':  out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\b': out += "\\b"; break;
            case '\f': out += "\\f"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (c < 0x20) {
                    char buf[7];
                    std::snprintf(buf, sizeof(buf), "\\u%04x", c);
                    out += buf;
                } else {
                    out += static_cast<char>(c);
                }
                break;
        }
    }
    return out;
}

struct FlowDirectionKey {
    std::string_view src_ip;
    std::string_view dst_ip;
    std::string_view protocol;
    uint16_t src_port = 0;
    uint16_t dst_port = 0;

    bool operator==(const FlowDirectionKey& other) const {
        return src_port == other.src_port &&
               dst_port == other.dst_port &&
               src_ip == other.src_ip &&
               dst_ip == other.dst_ip &&
               protocol == other.protocol;
    }
};

struct FlowDirectionKeyHash {
    size_t operator()(const FlowDirectionKey& k) const {
        const std::hash<std::string_view> str_hash;
        size_t h = str_hash(k.src_ip);
        h ^= str_hash(k.dst_ip) + 0x9e3779b9u + (h << 6) + (h >> 2);
        h ^= str_hash(k.protocol) + 0x9e3779b9u + (h << 6) + (h >> 2);
        h ^= (static_cast<size_t>(k.src_port) << 16) | static_cast<size_t>(k.dst_port);
        return h;
    }
};

}  // namespace

TrafficSummary compute_traffic_summary(const PcapReadResult& result) {
    TrafficSummary s;
    s.truncated_eof = result.truncated_eof;

    if (result.packets.empty()) {
        return s;
    }

    std::unordered_set<std::string_view> src_ips;
    std::unordered_set<std::string_view> dst_ips;
    double min_ts = result.packets.front().timestamp;
    double max_ts = min_ts;

    for (const auto& pkt : result.packets) {
        ++s.total_packets;
        s.total_bytes += pkt.packet_size;

        if (pkt.protocol == "TCP") ++s.tcp_packets;
        else if (pkt.protocol == "UDP") ++s.udp_packets;
        else if (pkt.protocol == "ICMP") ++s.icmp_packets;
        else ++s.other_packets;

        if (!pkt.src_ip.empty()) src_ips.insert(pkt.src_ip);
        if (!pkt.dst_ip.empty()) dst_ips.insert(pkt.dst_ip);

        min_ts = std::min(min_ts, pkt.timestamp);
        max_ts = std::max(max_ts, pkt.timestamp);
    }

    s.average_packet_size = static_cast<double>(s.total_bytes) / static_cast<double>(s.total_packets);
    s.unique_src_ips = src_ips.size();
    s.unique_dst_ips = dst_ips.size();
    s.duration_seconds = std::max(0.0, max_ts - min_ts);
    s.packets_per_second = (s.duration_seconds > 0.0)
                               ? (static_cast<double>(s.total_packets) / s.duration_seconds)
                               : 0.0;
    return s;
}

bool write_packets_csv(const std::string& output_path,
                       const std::vector<PacketRecord>& packets,
                       std::string& error_msg,
                       const std::string& schema_version) {
    if (schema_version != "v1" && schema_version != "v2") {
        error_msg = "Unsupported CSV schema version '" + schema_version + "' (expected 'v1' or 'v2').";
        return false;
    }

    std::ofstream out(output_path, std::ios::binary);
    if (!out.is_open()) {
        error_msg = "Failed to open CSV output file: " + output_path;
        return false;
    }

    if (schema_version == "v1") {
        out << "packet_index,timestamp,packet_size,captured_size,"
            << "src_ip,dst_ip,src_port,dst_port,protocol,truncated\n";
    } else {
        out << "packet_index,timestamp,packet_size,captured_size,"
            << "src_ip,dst_ip,src_port,dst_port,protocol,truncated,"
            << "tcp_flags,syn_flag,ack_flag,rst_flag,fin_flag,psh_flag,urg_flag,direction\n";
    }

    std::unordered_set<FlowDirectionKey, FlowDirectionKeyHash> fwd_directions;
    out << std::fixed << std::setprecision(6);
    for (const auto& pkt : packets) {
        out << pkt.index << ","
            << pkt.timestamp << ","
            << pkt.packet_size << ","
            << pkt.captured_size << ","
            << csv_escape(pkt.src_ip) << ","
            << csv_escape(pkt.dst_ip) << ",";
        if (pkt.src_port) out << *pkt.src_port;
        out << ",";
        if (pkt.dst_port) out << *pkt.dst_port;
        out << ","
            << csv_escape(pkt.protocol) << ","
            << (pkt.truncated ? "true" : "false");

        if (schema_version == "v2") {
            const char* dir = "unknown";
            if (!pkt.src_ip.empty() && !pkt.dst_ip.empty()) {
                const uint16_t sp = pkt.src_port.value_or(0);
                const uint16_t dp = pkt.dst_port.value_or(0);
                const FlowDirectionKey fwd_key{pkt.src_ip, pkt.dst_ip, pkt.protocol, sp, dp};
                const FlowDirectionKey rev_key{pkt.dst_ip, pkt.src_ip, pkt.protocol, dp, sp};
                if (fwd_directions.count(fwd_key)) {
                    dir = "fwd";
                } else if (fwd_directions.count(rev_key)) {
                    dir = "bwd";
                } else {
                    fwd_directions.insert(fwd_key);
                    dir = "fwd";
                }
            }

            const uint8_t fl = pkt.has_tcp_flags ? pkt.tcp_flags : 0;
            out << ",";
            if (pkt.has_tcp_flags) out << static_cast<unsigned>(fl);
            out << "," << ((fl & 0x02u) ? 1 : 0)
                << "," << ((fl & 0x10u) ? 1 : 0)
                << "," << ((fl & 0x04u) ? 1 : 0)
                << "," << ((fl & 0x01u) ? 1 : 0)
                << "," << ((fl & 0x08u) ? 1 : 0)
                << "," << ((fl & 0x20u) ? 1 : 0)
                << "," << dir;
        }
        out << "\n";
    }

    if (!out.good()) {
        error_msg = "Failed while writing CSV output file: " + output_path;
        return false;
    }
    return true;
}

bool write_summary_json(const std::string& output_path,
                        const std::string& input_file,
                        const TrafficSummary& summary,
                        std::string& error_msg) {
    std::ofstream out(output_path, std::ios::binary);
    if (!out.is_open()) {
        error_msg = "Failed to open JSON output file: " + output_path;
        return false;
    }

    out << "{\n"
        << "  \"input_file\": \"" << json_escape(input_file) << "\",\n"
        << "  \"total_packets\": " << summary.total_packets << ",\n"
        << "  \"total_bytes\": " << summary.total_bytes << ",\n"
        << "  \"average_packet_size\": " << std::fixed << std::setprecision(2) << summary.average_packet_size << ",\n"
        << "  \"tcp_packets\": " << summary.tcp_packets << ",\n"
        << "  \"udp_packets\": " << summary.udp_packets << ",\n"
        << "  \"icmp_packets\": " << summary.icmp_packets << ",\n"
        << "  \"other_packets\": " << summary.other_packets << ",\n"
        << "  \"unique_src_ips\": " << summary.unique_src_ips << ",\n"
        << "  \"unique_dst_ips\": " << summary.unique_dst_ips << ",\n"
        << "  \"duration_seconds\": " << std::fixed << std::setprecision(6) << summary.duration_seconds << ",\n"
        << "  \"packets_per_second\": " << std::fixed << std::setprecision(4) << summary.packets_per_second << ",\n"
        << "  \"truncated_eof\": " << (summary.truncated_eof ? "true" : "false") << "\n"
        << "}\n";

    if (!out.good()) {
        error_msg = "Failed while writing JSON output file: " + output_path;
        return false;
    }
    return true;
}

}  // namespace nids
