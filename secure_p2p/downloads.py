import re
from itertools import count
from pathlib import Path

from secure_p2p.protocol import TEXT_ENCODING, Attachment

DOWNLOADS_FOLDER = Path.home() / "Downloads"
VOICE_EXTENSION = ".wav"
FALLBACK_NAME = "download"
MAX_STEM_BYTES = 180
MAX_EXTENSION_CHARACTERS = 16
# The other side picks the name, so it must not point at another folder or use the marks that reverse text, which can
# make "photo" + a mark + "gnp.exe" look like an image.
_UNSAFE_CHARACTERS = re.compile(r'[<>:"/\\|?*\x00-\x1f\u200e\u200f\u202a-\u202e\u2066-\u2069]')
# Windows sends anything written to these names to a device, whatever the extension.
_DEVICE_NAME = re.compile(r"(con|prn|aux|nul|com\d|lpt\d)(\.|$)", re.IGNORECASE)


def save_to_downloads(attachment: Attachment, folder: Path = DOWNLOADS_FOLDER) -> Path:
    """Never replaces a file. A taken name gets a number, as in "photo (1).png"."""
    safe_name = _UNSAFE_CHARACTERS.sub("_", attachment.name).strip(" .") or FALLBACK_NAME
    name = Path(f"_{safe_name}" if _DEVICE_NAME.match(safe_name) else safe_name)
    extension = VOICE_EXTENSION if attachment.is_voice else name.suffix[:MAX_EXTENSION_CHARACTERS]
    stem = name.stem.encode(TEXT_ENCODING)[:MAX_STEM_BYTES].decode(TEXT_ENCODING, errors="ignore")
    folder.mkdir(parents=True, exist_ok=True)
    for number in count():
        path = folder / (f"{stem} ({number}){extension}" if number else f"{stem}{extension}")
        try:
            with path.open("xb") as file:
                file.write(attachment.content)
        except FileExistsError:
            continue
        return path
