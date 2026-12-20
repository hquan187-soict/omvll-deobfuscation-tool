#!/usr/bin/env python3
# Ve CFG cua than ham va do thi chuyen trang thai tu cung mot lan phan tich.
import argparse
from itertools import islice
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tool"))
import deob_strings as D
import detect3


def render(dot, path, nodes, edges, stagger=False):
    spacing = "nodesep=0.03 ranksep=0.16" if stagger else "nodesep=0.12 ranksep=0.43"
    lines = [
        'digraph cfg {',
        f'graph [rankdir=TB bgcolor=white dpi=192 {spacing} pad=0.08]',
        'node [shape=box style=filled fontname="Menlo" fontsize=11 fontcolor="#10263e" '
        'color="#547699" width=0 height=0 margin="0.035,0.03"]',
        'edge [color="#436180" arrowsize=0.62 penwidth=1.3]',
    ]
    for addr, (label, color) in nodes.items():
        lines.append(f'n{addr} [label={json.dumps(label)} fillcolor="{color}"]')
    for i, (src, dst) in enumerate(sorted(edges)):
        assert src in nodes and dst in nodes, (src, dst)
        # Xep lech tang de cac nhanh dispatcher khong dan thanh mot hang ngang.
        length = 1 + i % 3 if stagger else 1
        lines.append(f'n{src} -> n{dst} [minlen={length}]')
    lines.append('}')
    subprocess.run([dot, "-Tpng", "-o", path], input="\n".join(lines), text=True, check=True)
    print(f"{path}: {len(nodes)} nodes, {len(edges)} edges")


def plot(program, result, dot, prefix):
    # detect3 da go wrapper va giu lai CFG tu BasicBlockModel trong dispatcher.
    disp = result["dispatcher"]
    nodes = {}
    for addr, block in disp["blocks"].items():
        ins = program.getListing().getInstructionAt(block.getFirstStartAddress())
        # Ban sao dispatcher co the bat dau o cuoi mot block khac.
        dispatch = addr in disp["region"] or any(
            addr <= pc <= block.getMaxAddress().getOffset() for pc in disp["extra_ins"])
        nodes[addr] = (f"{addr:x}\n{ins.getMnemonicString()}", "#ffda92" if dispatch else "#e4efff")
    edges = [(src, dst) for src, targets in disp["succ"].items() for dst in targets]
    render(dot, f"{prefix}_obfuscated.png", nodes, edges, stagger=True)

    # edges luu gia tri trang thai dich, khong phai dia chi case.
    states = result["states"]
    start = states[result["state0"]]
    nodes = {}
    for i, addr in enumerate(result["cases"]):
        instructions = program.getListing().getInstructions(disp["blocks"][addr], True)
        preview = "\n".join(map(str, islice(instructions, 2)))
        title, color = f"case_{i}", "#e4efff"
        if addr == start:
            title, color = "START\n" + title, "#95edc5"
        if result["case_info"][addr]["exit"]:
            title, color = "RET\n" + title, "#ffb9b2"
        nodes[addr] = (f"{title}\n{addr:x}\n{preview}", color)
    edges = [(src, states[s]) for src, targets in result["edges"].items()
             for s in targets if s in states]
    render(dot, f"{prefix}_recovered.png", nodes, edges)


def main():
    parser = argparse.ArgumentParser(description="Ve CFG truoc va sau khi khoi phuc CFF")
    parser.add_argument("file")
    parser.add_argument("--entry", required=True)
    parser.add_argument("--out", required=True, type=Path)
    args = parser.parse_args()
    if not Path(args.file).is_file():
        parser.error(f"Khong thay file {args.file}")
    dot = shutil.which("dot") or shutil.which("dot", path="/opt/homebrew/bin")
    if not dot:
        parser.error("Khong thay dot (brew install graphviz)")
    os.environ.setdefault("GHIDRA_INSTALL_DIR", "/opt/homebrew/opt/ghidra/libexec")
    with D.open_so(args.file) as flat:
        program = flat.getCurrentProgram()
        _, objs = detect3.detect_program(flat, program)
        func = objs["real_of"].get(args.entry) or D.find_entry(program, args.entry)
        if not func:
            parser.error(f"Khong thay ham {args.entry}")
        target = objs["cff_of"].get(func.getEntryPoint().getOffset())
        if not target:
            parser.error(f"Khong khoi phuc duoc CFF cho {args.entry}")
        args.out.parent.mkdir(parents=True, exist_ok=True)
        plot(program, target[1], dot, args.out)


if __name__ == "__main__":
    main()
