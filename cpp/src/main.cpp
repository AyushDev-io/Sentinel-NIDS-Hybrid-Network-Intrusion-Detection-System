#include "pcap_reader.hpp"
#include "traffic_analyzer.hpp"

#include <filesystem>
#include <iomanip>
#include <iostream>
#include <string>

#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#endif

namespace fs = std::filesystem;

namespace {

bool probe_npcap_runtime() {
#ifdef _WIN32
    HMODULE h = LoadLibraryA("C:\\Windows\\System32\\Npcap\\wpcap.dll");
    if (!h) {
        h = LoadLibraryA("wpcap.dll");
    }
    if (h) {
        FreeLibrary(h);
        return true;
    }
    return false;
#else
    return false;
#endif
}

}  // namespace

int main(int argc, char* argv[]) {
    if (argc == 2 && std::string(argv[1]) == "--probe-npcap") {
        const bool ok = probe_npcap_runtime();
        std::cout << (ok ? "Npcap runtime (wpcap.dll): AVAILABLE\n"
                         : "Npcap runtime (wpcap.dll): NOT AVAILABLE\n");
        return ok ? 0 : 2;
    }

    std::string schema_version = "v1";
    std::string pcap_path;
    fs::path output_dir = fs::path("data/output");
    int positional = 0;

    for (int i = 1; i < argc; ++i) {
        const std::string arg = argv[i];
        if (arg == "--schema") {
            if (i + 1 >= argc) {
                std::cerr << "Error: --schema requires an argument ('v1' or 'v2').\n";
                return 1;
            }
            schema_version = argv[++i];
        } else if (arg.rfind("--", 0) == 0) {
            std::cerr << "Error: Unknown flag '" << arg << "'.\n";
            return 1;
        } else {
            if (positional == 0) pcap_path = arg;
            else if (positional == 1) output_dir = fs::path(arg);
            else {
                std::cerr << "Usage: pcap_analyzer <input.pcap> [output_dir] [--schema v1|v2]\n";
                return 1;
            }
            ++positional;
        }
    }

    if (pcap_path.empty()) {
        std::cerr << "Usage: pcap_analyzer <input.pcap> [output_dir] [--schema v1|v2]\n";
        return 1;
    }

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

    if (!nids::write_packets_csv(csv_path.string(), read_result.packets, error_msg, schema_version)) {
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
              << ", Other=" << summary.other_packets << ") [schema=" << schema_version << "]\n";
    std::cout << "Avg size: " << std::fixed << std::setprecision(2) << summary.average_packet_size
              << " bytes | Rate: " << std::setprecision(4) << summary.packets_per_second << " pkt/s\n";
    std::cout << "Wrote: " << csv_path.string() << "\n";
    std::cout << "Wrote: " << json_path.string() << "\n";

    return 0;
}
