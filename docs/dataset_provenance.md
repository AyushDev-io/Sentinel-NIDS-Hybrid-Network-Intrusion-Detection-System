# Dataset Provenance (Phase 2)

## Selected Dataset
- **Dataset:** CIC-DDoS2019 (Canadian Institute for Cybersecurity, University of New Brunswick)
- **Paper Citation:** Iman Sharafaldin, Arash Habibi Lashkari, Saqib Hakak, and Ali A. Ghorbani, *"Developing Realistic Distributed Denial of Service (DDoS) Attack Dataset and Taxonomy"*, IEEE International Carnahan Conference on Security Technology (ICCST), 2019.
- **Official Portal:** https://www.unb.ca/cic/datasets/ddos-2019.html (and CIC-IDS2017 inspected at https://www.unb.ca/cic/datasets/ids-2017.html)
- **Access Note:** The official `cicresearch.ca` portal places a web registration form (`insert.php`) before file browsing. Per user authorization on `2026-12-12` to use an openly accessible public dataset mirror, the two smallest cross-day CSV files were acquired from the public Hugging Face mirror `baalajimaestro/CICDDoS2019` and cryptographically verified against the repository's SHA-256 checksums.

## Acquired Files (`data/raw/`, unmodified originals)
1. **`01-12_UDPLag.csv`** (Capture Day 1: `2018-12-01`)
   - Source URL: `https://huggingface.co/datasets/baalajimaestro/CICDDoS2019/resolve/main/01-12/UDPLag.csv`
   - Download Date: `2026-12-12`
   - Size: `157,968,770` bytes (~158.0 MB)
   - SHA-256: `f67708a8462509932759ffed7eb92dca0f423267609d1be38a461708d4ea5b7e`
   - Raw Rows: `370,605` (`UDP-lag`: `366,461`, `BENIGN`: `3,705`, `WebDDoS`: `439`)
2. **`03-11_Portmap.csv`** (Capture Day 2: `2018-11-03`)
   - Source URL: `https://huggingface.co/datasets/baalajimaestro/CICDDoS2019/resolve/main/03-11/Portmap.csv`
   - Download Date: `2026-12-12`
   - Size: `78,611,080` bytes (~78.6 MB)
   - SHA-256: `d0148da21f3c645b32b21b59386721eddd497a16e3de4e2950391e575fca2e28`
   - Raw Rows: `191,694` (`Portmap`: `186,960`, `BENIGN`: `4,734`)
