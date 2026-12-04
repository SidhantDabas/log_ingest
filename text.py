import re
from pathlib import Path


ANSI_ESCAPE = re.compile(r"\x1B(?:[@-Z\\-_]|\[[0-?]*[ -/]*[@-~])")
CONTROL_CHARACTERS = re.compile(r"[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]")


def decode_log(path: Path) -> tuple[str, str]:
    raw = path.read_bytes()
    for encoding in ("utf-8-sig", "gb18030"):
        try:
            return raw.decode(encoding), encoding
        except UnicodeDecodeError:
            continue
    raise UnicodeError("File is neither valid UTF-8 nor GB18030")


def clean_text(text: str) -> str:
    text = ANSI_ESCAPE.sub("", text)
    text = CONTROL_CHARACTERS.sub("", text)
    return text.replace("\r\n", "\n").replace("\r", "\n")
