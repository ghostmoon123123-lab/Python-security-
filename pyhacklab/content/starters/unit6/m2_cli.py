# Mission 6.2: A real command-line tool
#   python workspace/unit6/m2_cli.py --help
#   python workspace/unit6/m2_cli.py 192.168.56.101 -p 22,80 -t 2
import argparse


def build_parser():
    parser = argparse.ArgumentParser(description="Lab port scanner (settings only, for now)")
    # TODO: add these arguments:
    #   target            positional (required)
    #   -p / --ports      text, default "1-1024"
    #   -t / --timeout    float, default 0.5
    #   --workers         int, default 100
    return parser


if __name__ == "__main__":
    args = build_parser().parse_args()
    print(args)
