#include "pcap_reader.hpp"
#include "traffic_analyzer.hpp"

#include <filesystem>
#include <iomanip>
#include <iostream>
#include <string>

namespace fs = std::filesystem;

int main(int argc, char* argv[]) {
    if (argc < 2 || argc > 3) {
        std::cerr << "Usage: pcap_analyzer <input.pcap> [output_dir]\n";
        return 1;
    }

    const std::string pcap_path = argv[1];
    const fs::path output_dir = (argc == 3) ? fs::path(argv[2]) : fs::path("data/output");

    nids::PcapReadResult read_result;
    std::string error_msg;
    if (!nids::read_pcap_file(pcap_path, read_result, error_msg)) {
        std::cerr << "Error: " << error_msg << "\n";
        return 1;
    }

    std::error_code ec;
    fs::create_directories(output_dir, ec);
    if (ec) {
        std::cerr << "Error: Failed to create output directory '" << output_dir.string()
                  << "': " << ec.message() << "\n";
        return 1;
    }

    const nids::TrafficSummary summary = nids::compute_traffic_summary(read_result);
    const fs::path csv_path = output_dir / "packets.csv";
    const fs::path json_path = output_dir / "traffic_summary.json";

    if (!nids::write_packets_csv(csv_path.string(), read_result.packets, error_msg)) {
        std::cerr << "Error: " << error_msg << "\n";
        return 1;
    }
    if (!nids::write_summary_json(json_path.string(), pcap_path, summary, error_msg)) {
        std::cerr << "Error: " << error_msg << "\n";
        return 1;
    }

    std::cout << "Processed " << summary.total_packets << " packet(s), "
              << summary.total_bytes << " bytes "
              << "(TCP=" << summary.tcp_packets
              << ", UDP=" << summary.udp_packets
              << ", ICMP=" << summary.icmp_packets
              << ", Other=" << summary.other_packets << ")\n";
    std::cout << "Avg size: " << std::fixed << std::setprecision(2) << summary.average_packet_size
              << " bytes | Rate: " << std::setprecision(4) << summary.packets_per_second << " pkt/s\n";
    std::cout << "Wrote: " << csv_path.string() << "\n";
    std::cout << "Wrote: " << json_path.string() << "\n";

    return 0;
}
