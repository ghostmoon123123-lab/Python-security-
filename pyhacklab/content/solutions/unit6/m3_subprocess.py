# Mission 6.3: Run nmap from Python (answer)
import subprocess


def nmap_cmd(target, ports, xml_out):
    return ["nmap", "-sV", "-p", ports, "-oX", xml_out, target]


def run(cmd, timeout=600):
    result = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    return result.returncode, result.stdout


if __name__ == "__main__":
    print(run(["id"]))
    print(nmap_cmd("192.168.56.101", "1-1024", "reports/scan.xml"))
