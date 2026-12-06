# Mission 2.6: Write the report (answer)
from pyhacklab.lablib import find_scanners, suspicious_ips  # from 2.3 and 2.5


def write_report(auth_path, web_path, out_path):
    lines = ["# Log review", "", "## SSH brute force", "", "| IP | Failures |", "|---|---|"]
    for ip, n in suspicious_ips(auth_path):
        lines.append(f"| {ip} | {n} |")
    lines += ["", "## Web scanners", ""]
    for ip in sorted(find_scanners(web_path)):
        lines.append(f"- {ip}")
    with open(out_path, "w") as f:
        f.write("\n".join(lines) + "\n")


if __name__ == "__main__":
    write_report("data/auth.log", "data/access.log", "reports/log_report.md")
    print(open("reports/log_report.md").read())
