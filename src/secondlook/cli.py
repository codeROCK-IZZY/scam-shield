"""Check a message from the command line:  secondlook "Your package is held, pay $1.99 at ..."  (or pipe text in)."""

from __future__ import annotations

import json
import sys

from secondlook.agent import Checker
from secondlook.llm import chat_model


def main() -> None:
    args = [a for a in sys.argv[1:] if not a.startswith("--")]
    text = " ".join(args).strip() or ("" if sys.stdin.isatty() else sys.stdin.read().strip())
    if not text or text in ("-h", "--help"):
        print(__doc__)
        return
    cm = chat_model()
    out = Checker(cm[0] if cm else None).run(text)
    if "--json" in sys.argv:
        print(json.dumps(out, indent=1))
        return
    print(f"\n{out['headline'].upper()}  ({out['points']} warning points)\n")
    for f in out["flags"]:
        print(f"  [{f['tier']}] {f['title']}: \"{f['quote']}\"\n      {f['why']}")
    for step in out["advice"]["steps"]:
        print(f"  - {step['text']}" + (f" {step['url']}" if step.get("url") else ""))
    print()


if __name__ == "__main__":
    main()
