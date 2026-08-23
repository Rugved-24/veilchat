"""python -m veilchat host|join|demo"""

from __future__ import annotations

import argparse
import sys

from veilchat.demo import run_demo, run_net_demo


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="veilchat",
                                description="E2E encrypted console chat")
    sub = p.add_subparsers(dest="cmd", required=True)

    s_host = sub.add_parser("host", help="wait for a peer and chat")
    s_host.add_argument("--port", type=int, default=9400)
    s_host.add_argument("--name", default="bob")
    s_host.add_argument("--keys", default="keys")
    s_host.add_argument("--settle", type=float, default=0.0,
                        help="pause before reading input (scripted demos)")

    s_join = sub.add_parser("join", help="connect to a host and chat")
    s_join.add_argument("--address", default="127.0.0.1")
    s_join.add_argument("--port", type=int, default=9400)
    s_join.add_argument("--name", default="alice")
    s_join.add_argument("--keys", default="keys")
    s_join.add_argument("--settle", type=float, default=0.0,
                        help="pause before reading input (scripted demos)")

    s_demo = sub.add_parser("demo", help="scripted session, single window")
    s_demo.add_argument("--net", action="store_true",
                        help="drive the real TCP handshake, not just crypto")
    s_demo.set_defaults(func=lambda a: run_net_demo() if a.net else run_demo())

    def _run_chat_cmd(a):
        from veilchat import chat
        if a.cmd == "host":
            chat.host(a.port, a.name, a.keys, settle=a.settle)
        else:
            chat.join(a.address, a.port, a.name, a.keys, settle=a.settle)
        return 0

    s_host.set_defaults(func=_run_chat_cmd)
    s_join.set_defaults(func=_run_chat_cmd)
    args = p.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
