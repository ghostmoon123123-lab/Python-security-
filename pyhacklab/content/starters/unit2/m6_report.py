# Mission 2.6: Write the report
from pyhacklab.lablib import find_scanners, suspicious_ips  # from 2.3 and 2.5


def write_report(auth_path, web_path, out_path):
    # TODO: write a markdown file to out_path that has:
    #   - a title line starting with "# "
    #   - "## SSH brute force" with a table:  | IP | Failures |
    #     one row per suspicious_ips(auth_path) result
    #   - "## Web scanners" with one "- ip" line per scanner, sorted
    pass


if __name__ == "__main__":
    write_report("data/auth.log", "data/access.log", "reports/log_report.md")
    print(open("reports/log_report.md").read())
