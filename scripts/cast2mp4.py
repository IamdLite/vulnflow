"""Render an asciinema v2 cast to MP4 (pyte terminal emulator + Pillow + ffmpeg).

    python scripts/cast2mp4.py docs/demo/vulnflow-demo.cast docs/demo/vulnflow-demo.mp4 [--fps 10] [--idle 1.5]
"""
from __future__ import annotations

import argparse
import json
import subprocess
from pathlib import Path

import pyte
from PIL import Image, ImageDraw, ImageFont

FONT = "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf"
BOLD = "/usr/share/fonts/truetype/dejavu/DejaVuSansMono-Bold.ttf"
BG = (26, 27, 38)
FG = (192, 202, 245)
ANSI = {"black": (21, 22, 30), "red": (247, 118, 142), "green": (158, 206, 106), "brown": (224, 175, 104),
        "yellow": (224, 175, 104), "blue": (122, 162, 247), "magenta": (187, 154, 247), "cyan": (125, 207, 255),
        "white": (169, 177, 214), "brightblack": (65, 72, 104), "brightred": (247, 118, 142),
        "brightgreen": (158, 206, 106), "brightyellow": (224, 175, 104), "brightblue": (122, 162, 247),
        "brightmagenta": (187, 154, 247), "brightcyan": (125, 207, 255), "brightwhite": (192, 202, 245)}


def colour(c: str, default):
    if c == "default":
        return default
    if c in ANSI:
        return ANSI[c]
    if len(c) == 6:
        try:
            return tuple(int(c[i:i + 2], 16) for i in (0, 2, 4))
        except ValueError:
            pass
    return default


def render(screen: pyte.Screen, font, bold, cw: int, ch: int) -> Image.Image:
    img = Image.new("RGB", (screen.columns * cw + 24, screen.lines * ch + 24), BG)
    d = ImageDraw.Draw(img)
    for y in range(screen.lines):
        row = screen.buffer[y]
        for x in range(screen.columns):
            c = row[x]
            fg, bg = colour(c.fg, FG), colour(c.bg, BG)
            if c.reverse:
                fg, bg = bg, fg
            px, py = 12 + x * cw, 12 + y * ch
            if bg != BG:
                d.rectangle([px, py, px + cw - 1, py + ch - 1], fill=bg)
            ch_ = c.data
            if ch_ and 0x2800 <= ord(ch_[0]) <= 0x28FF:      # braille spinner: not in DejaVu Sans Mono
                ch_ = "◐◓◑◒"[ord(ch_[0]) % 4]
            if ch_.strip():
                d.text((px, py), ch_, font=bold if c.bold else font, fill=fg)
    return img


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("cast")
    ap.add_argument("mp4")
    ap.add_argument("--fps", type=int, default=10)
    ap.add_argument("--idle", type=float, default=1.5, help="cap pauses longer than this (seconds)")
    ap.add_argument("--size", type=int, default=15)
    a = ap.parse_args()
    lines = Path(a.cast).read_text().splitlines()
    head = json.loads(lines[0])
    screen = pyte.Screen(head["width"], head["height"])
    stream = pyte.ByteStream(screen)
    font, bold = ImageFont.truetype(FONT, a.size), ImageFont.truetype(BOLD, a.size)
    cw = int(font.getlength("M"))
    ch = int(a.size * 1.25)
    frames = Path(a.mp4).with_suffix(".frames")
    frames.mkdir(exist_ok=True)
    for old in frames.glob("*.png"):
        old.unlink()
    events = [json.loads(l) for l in lines[1:] if l.strip()]
    t_prev, clock, n = 0.0, 0.0, 0
    next_frame = 0.0
    last = None
    for t, kind, data in events + [[events[-1][0] + 3, "o", ""]]:
        clock += min(t - t_prev, a.idle)
        t_prev = t
        while next_frame <= clock:        # emit the current screen for every frame slot that has elapsed
            if last is None:
                last = render(screen, font, bold, cw, ch)
            last.save(frames / f"{n:06d}.png")
            n += 1
            next_frame += 1 / a.fps
        if kind == "o" and data:
            stream.feed(data.encode())
            last = None
    subprocess.run(["ffmpeg", "-y", "-loglevel", "error", "-framerate", str(a.fps), "-i", str(frames / "%06d.png"),
                    "-c:v", "libx264", "-pix_fmt", "yuv420p", "-vf", "pad=ceil(iw/2)*2:ceil(ih/2)*2", a.mp4], check=True)
    for f in frames.glob("*.png"):
        f.unlink()
    frames.rmdir()
    print(f"{a.mp4}: {n} frames, {n / a.fps:.0f}s")


if __name__ == "__main__":
    main()
