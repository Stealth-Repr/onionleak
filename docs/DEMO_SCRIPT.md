# Live demo (about 8 minutes)

Before class: `docker compose up -d --build` in `lab/` (give Tor ~2 min to publish), `./get-addresses.sh`,
`sudo systemctl start tor`, open Tor Browser on a phone on mobile data with the apache address.

1. **It is live Tor (1 min).** `docker compose logs tor | grep -i -e bootstrapped -e descriptor`; show the phone loading the `.onion` over mobile data.
2. **Baseline (1 min).** `./onionscan-baseline.sh <addr>`: OnionScan rejects the 56-char address. 0 of 3.
3. **Scan (2 min).** `onionleak scan -f lab/targets.txt --truth lab/ground_truth.json -o report`. Point at the request log (seconds per request = real circuits), the three scores, the correlation panel, then the criteria table (9/9, 0 FP on hardened).
4. **Report (2 min).** `xdg-open report.html`: `.git` with developer email, public IP vs the downgraded `site1.com`, GA/AdSense ID, EXIF GPS, masked `.env`, fixes and CVSS.
5. **NSE (30 s).** `proxychains4 -f lab/proxychains-tor.conf nmap -sT -Pn -p 80 --script nse/onion-status-leak.nse,nse/onion-git-exposure.nse <apache-addr>`: same findings as Python.
6. **Fix and re-scan (1.5 min).** `cd lab && ./fix.sh all`, then `onionleak scan -f lab/targets.txt --baseline report.json -o after`: scores drop, resolved findings listed.
7. **CI gate (20 s).** `onionleak scan ... --fail-on high; echo $?` gives 1.

Likely viva questions
- Why is a bare `Server: nginx` Info, not Low? So the hardened control can meet "0 findings above Info"; documented as a deviation from the proposal table.
- Why not probe leaked hostnames? Scope and PECA 2016.
- What does a timeout mean? Incomplete, never clean.
- Why checksum-validate addresses? To tell a typo from an unreachable service.
