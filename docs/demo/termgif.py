"""Run shell commands for real and render the session as an animated GIF.

usage: python termgif.py SCRIPT OUT.gif [--cwd DIR] [--cols 100] [--rows 26]

SCRIPT has one command per line; lines starting with '#' are shown as
comments. Each command runs in a fresh shell in --cwd, and its real output is
drawn. Needs Pillow.
"""

from __future__ import annotations

import argparse
import os
import re
import subprocess
from pathlib import Path

from PIL import Image, ImageDraw, ImageFont

ANSI = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")
BG = (24, 24, 27)
FG = (204, 204, 204)
PROMPT = (35, 209, 139)
CMD = (255, 255, 255)
DIM = (120, 120, 130)
FONT = "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf"

Line = list[tuple[str, tuple[int, int, int]]]


class Recorder:
    def __init__(self, cols: int, rows: int) -> None:
        self.cols, self.rows = cols, rows
        self.font = ImageFont.truetype(FONT, 15)
        self.cw, self.ch = self.font.getlength("M"), 19
        self.size = (int(cols * self.cw) + 24, rows * self.ch + 24)
        self.screen: list[Line] = []
        self.frames: list[Image.Image] = []
        self.durations: list[int] = []

    def snap(self, ms: int) -> None:
        img = Image.new("RGB", self.size, BG)
        draw = ImageDraw.Draw(img)
        for y, line in enumerate(self.screen[-self.rows :]):
            x = 12.0
            for text, colour in line:
                draw.text((x, 12 + y * self.ch), text, font=self.font, fill=colour)
                x += self.cw * len(text)
        self.frames.append(img.convert("P", palette=Image.ADAPTIVE, colors=16))
        self.durations.append(ms)

    def show_command(self, start: int, text: str) -> None:
        del self.screen[start:]
        width = self.cols - 2
        chunks = [text[k : k + width] for k in range(0, max(len(text), 1), width)]
        self.screen.append([("$ ", PROMPT), (chunks[0], CMD)])
        self.screen.extend([("  ", PROMPT), (c, CMD)] for c in chunks[1:])

    def show_output(self, out: str) -> None:
        for raw in out.splitlines():
            line = raw.expandtabs()
            while len(line) > self.cols:
                self.screen.append([(line[: self.cols], FG)])
                line = "  " + line[self.cols :]
            self.screen.append([(line, FG)])


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("script")
    ap.add_argument("out")
    ap.add_argument("--cwd", default=".")
    ap.add_argument("--cols", type=int, default=100)
    ap.add_argument("--rows", type=int, default=26)
    ap.add_argument("--env", action="append", default=[], help="NAME=VALUE")
    a = ap.parse_args()
    env = dict(os.environ, COLUMNS=str(a.cols), NO_COLOR="1", TERM="dumb")
    for kv in a.env:
        name, value = kv.split("=", 1)
        env[name] = value

    rec = Recorder(a.cols, a.rows)
    for command in Path(a.script).read_text().splitlines():
        if not command.strip():
            continue
        if command.startswith("#"):
            rec.screen.append([(command, DIM)])
            rec.snap(900)
            continue
        start = len(rec.screen)
        for i in range(0, len(command) + 1, 4):
            rec.show_command(start, command[:i])
            rec.snap(35)
        rec.show_command(start, command)
        rec.snap(400)
        # The script is the demo author's own file; running it through a shell is the point.
        p = subprocess.run(  # noqa: S602
            command,
            shell=True,
            cwd=a.cwd,
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        rec.show_output(ANSI.sub("", p.stdout + p.stderr).rstrip("\n"))
        rec.snap(2600)
    rec.snap(3000)
    rec.frames[0].save(
        a.out,
        save_all=True,
        append_images=rec.frames[1:],
        duration=rec.durations,
        loop=0,
        optimize=True,
    )
    print(f"{len(rec.frames)} frames -> {a.out} ({os.path.getsize(a.out) // 1024} KiB)")


if __name__ == "__main__":
    main()
