"""Plays or records in a process of its own, started and killed by `audio.py`. Never stops a stream itself."""

import os
import queue
import sys
import time

import numpy as np
import sounddevice as sd

from secure_p2p.audio import RECORDING_CHANNELS, RECORDING_SAMPLE_TYPE, SAMPLE_RATE_HZ, STARTED, decode_wav

# The end of a clip is still in the sound card's buffer when its length is up.
CLIP_END_SECONDS = 0.5
UINT8_SILENCE = 128


class ClipPlayer:
    """A stream callback that follows the clip with silence, because ending the stream could deadlock too."""

    def __init__(self, samples: np.ndarray):
        self._samples = samples
        self._silence = UINT8_SILENCE if samples.dtype == np.uint8 else 0
        self._position = 0

    def __call__(self, output: np.ndarray, frame_count: int, time_info, status) -> None:
        piece = self._samples[self._position : self._position + frame_count]
        output[: len(piece)] = piece
        output[len(piece) :] = self._silence
        self._position += len(piece)


def report_started() -> None:
    sys.stdout.buffer.write(STARTED)
    sys.stdout.buffer.flush()


def play() -> None:
    samples, sample_rate_hz = decode_wav(sys.stdin.buffer.read())
    stream = sd.OutputStream(
        samplerate=sample_rate_hz, channels=samples.shape[1], dtype=samples.dtype, callback=ClipPlayer(samples)
    )
    stream.start()
    report_started()
    time.sleep(len(samples) / sample_rate_hz + CLIP_END_SECONDS)


def record() -> None:
    blocks: queue.SimpleQueue[bytes] = queue.SimpleQueue()
    stream = sd.InputStream(
        samplerate=SAMPLE_RATE_HZ,
        channels=RECORDING_CHANNELS,
        dtype=RECORDING_SAMPLE_TYPE,
        callback=lambda block, *_: blocks.put(block.tobytes()),
    )
    stream.start()
    report_started()
    while True:
        sys.stdout.buffer.write(blocks.get())
        sys.stdout.buffer.flush()


if __name__ == "__main__":
    try:
        {"play": play, "record": record}[sys.argv[1]]()
    except sd.PortAudioError as error:
        sys.stdout.buffer.write(str(error).encode())
        sys.stdout.buffer.flush()
    except OSError:
        pass  # The window is gone.
    # A normal exit would stop the streams first.
    os._exit(0)
