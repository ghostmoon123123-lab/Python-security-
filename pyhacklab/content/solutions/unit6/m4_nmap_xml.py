# Mission 6.4: Parse nmap's XML (answer)
import xml.etree.ElementTree as ET


def parse_nmap(path):
    root = ET.parse(path).getroot()
    found = []
    for host in root.iter("host"):
        addr = host.find("address").get("addr")
        for port in host.iter("port"):
            if port.find("state").get("state") != "open":
                continue
            service = port.find("service")
            found.append({
                "host": addr,
                "port": int(port.get("portid")),
                "proto": port.get("protocol"),
                "service": service.get("name", ""),
                "product": service.get("product", ""),
                "version": service.get("version", ""),
            })
    return sorted(found, key=lambda svc: svc["port"])


if __name__ == "__main__":
    for svc in parse_nmap("data/nmap_sample.xml"):
        print(svc)
