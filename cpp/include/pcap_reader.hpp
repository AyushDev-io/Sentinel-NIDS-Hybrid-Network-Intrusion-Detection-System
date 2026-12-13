#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <vector>

namespace nids {

struct PacketRecord {
    uint64_t index = 0;                 // 1-based packet sequence number
    double timestamp = 0.0;             // Seconds since Unix epoch
    uint32_t packet_size = 0;           // Original wire length (orig_len)
    uint32_t captured_size = 0;         // Captured bytes present in file (incl_len)
    std::string src_ip;                 // Empty if unavailable (e.g. non-IP)
    std::string dst_ip;                 // Empty if unavailable
    std::optional<uint16_t> src_port;   // Present for TCP/UDP when header fits
    std::optional<uint16_t> dst_port;   // Present for TCP/UDP when header fits
    std::string protocol = "OTHER";     // TCP, UDP, ICMP, ARP, OTHER, etc.
    uint8_t tcp_flags = 0;              // Raw TCP flag bits when TCP header >= 14 bytes
    bool has_tcp_flags = false;         // True if tcp_flags byte was parsed
    bool truncated = false;             // True if packet data was shorter than expected
};

struct PcapReadResult {
    uint32_t link_type = 0;
    std::vector<PacketRecord> packets;
    bool truncated_eof = false;         // True if file ended mid-packet/header
};

// Reads a standard .pcap file sequentially. Returns false on file-open or header errors.
bool read_pcap_file(const std::string& path, PcapReadResult& result, std::string& error_msg);

}  // namespace nids
