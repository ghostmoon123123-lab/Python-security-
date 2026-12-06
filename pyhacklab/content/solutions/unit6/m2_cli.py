# Mission 6.2: A real command-line tool (answer)
import argparse


def build_parser():
    parser = argparse.ArgumentParser(description="Lab port scanner (settings only, for now)")
    parser.add_argument("target", help="host to scan (must be in your lab)")
    parser.add_argument("-p", "--ports", default="1-1024", help="ports, like 22,80,8000-8100")
    parser.add_argument("-t", "--timeout", type=float, default=0.5, help="seconds per port")
    parser.add_argument("--workers", type=int, default=100, help="threads to use")
    return parser


if __name__ == "__main__":
    args = build_parser().parse_args()
    print(args)
