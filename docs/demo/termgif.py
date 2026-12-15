#!/usr/bin/env python3
"""Run shell commands for real and render the session as an animated GIF.

usage: termgif.py SCRIPT OUT.gif [--cwd DIR] [--cols 100] [--rows 28]
SCRIPT: one command per line; lines starting with '#' are shown as comments.
"""
import argparse, os, re, subprocess
from PIL import Image, ImageDraw, ImageFont

ANSI = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")
BG, FG, PROMPT, CMD, DIM = (24, 24, 27), (204, 204, 204), (35, 209, 139), (255, 255, 255), (120, 120, 130)

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("script"); ap.add_argument("out")
    ap.add_argument("--cwd", default=".")
    ap.add_argument("--cols", type=int, default=100)
    ap.add_argument("--rows", type=int, default=26)
    ap.add_argument("--env", action="append", default=[])
    a = ap.parse_args()
    env = dict(os.environ, COLUMNS=str(a.cols), NO_COLOR="1", TERM="dumb")
    for kv in a.env:
        k, v = kv.split("=", 1); env[k] = v
    font = ImageFont.truetype("/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf", 15)
    cw, ch = font.getlength("M"), 19
    W, H = int(a.cols * cw) + 24, a.rows * ch + 24
    screen = []  # list of [(text, colour)]
    frames, durations = [], []

    def snap(ms):
        img = Image.new("RGB", (W, H), BG); d = ImageDraw.Draw(img)
        for y, line in enumerate(screen[-a.rows:]):
            x = 12
            for text, col in line:
                d.text((x, 12 + y * ch), text, font=font, fill=col); x += cw * len(text)
        frames.append(img.convert("P", palette=Image.ADAPTIVE, colors=16)); durations.append(ms)

    for raw in open(a.script).read().splitlines():
        if not raw.strip():
            continue
        if raw.startswith("#"):
            screen.append([(raw, DIM)]); snap(900); continue
        start = len(screen)
        def typed(t):
            del screen[start:]
            w = a.cols - 2
            chunks = [t[k:k + w] for k in range(0, max(len(t), 1), w)]
            screen.append([("$ ", PROMPT), (chunks[0], CMD)])
            for c in chunks[1:]:
                screen.append([("  ", PROMPT), (c, CMD)])
        for i in range(0, len(raw) + 1, 4):
            typed(raw[:i]); snap(35)
        typed(raw); snap(400)
        p = subprocess.run(raw, shell=True, cwd=a.cwd, env=env, capture_output=True, text=True)
        out = ANSI.sub("", p.stdout + p.stderr).rstrip("\n")
        for o in out.splitlines():
            o = o.expandtabs()
            while len(o) > a.cols:
                screen.append([(o[: a.cols], FG)]); o = "  " + o[a.cols:]
            screen.append([(o, FG)])
        snap(2600)
    snap(3000)
    frames[0].save(a.out, save_all=True, append_images=frames[1:], duration=durations, loop=0, optimize=True)
    print(f"{len(frames)} frames -> {a.out} ({os.path.getsize(a.out)//1024} KiB)")

if __name__ == "__main__":
    main()
