#pragma once

#include "pcap_reader.hpp"

#include <cstdint>
#include <string>

namespace nids {

struct TrafficSummary {
    uint64_t total_packets = 0;
    uint64_t total_bytes = 0;
    double average_packet_size = 0.0;
    uint64_t tcp_packets = 0;
    uint64_t udp_packets = 0;
    uint64_t icmp_packets = 0;
    uint64_t other_packets = 0;
    uint64_t unique_src_ips = 0;
    uint64_t unique_dst_ips = 0;
    double duration_seconds = 0.0;
    double packets_per_second = 0.0;
    bool truncated_eof = false;
};

TrafficSummary compute_traffic_summary(const PcapReadResult& result);

bool write_packets_csv(const std::string& output_path,
                       const std::vector<PacketRecord>& packets,
                       std::string& error_msg,
                       const std::string& schema_version = "v1");

bool write_summary_json(const std::string& output_path,
                        const std::string& input_file,
                        const TrafficSummary& summary,
                        std::string& error_msg);

}  // namespace nids
