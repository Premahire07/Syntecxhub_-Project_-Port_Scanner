# Basic scan (ports 1–1024)
python port_scanner.py scanme.nmap.org

# Custom port range
python port_scanner.py 192.168.1.1 -p 1-500

# CSV list of ports
python port_scanner.py example.com -p 22,80,443,8080,3306

# Mixed range + CSV
python port_scanner.py 10.0.0.1 -p 1-100,443,8080 --threads 200 --timeout 0.5

# Log results to file, show timeouts too
python port_scanner.py target.com --log scan.log --show-timeout