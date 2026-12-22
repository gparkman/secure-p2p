"""Records and plays voice clips, each in a process of its own that is killed to stop it.

shortcut: stopping a PortAudio stream on macOS can freeze the process for good (PortAudio issue 1174),
so the window never does it. Go back to streams in this process once sounddevice ships that fix.
"""

import io
import subprocess
import sys
import threading
import wave
from pathlib import Path

import numpy as np

SAMPLE_RATE_HZ = 44_100
RECORDING_CHANNELS = 1
RECORDING_SAMPLE_TYPE = np.dtype(np.float32)
# How much sound one read of a recording waits for, which is also what `loudness` covers.
RECORDING_READ_BYTES = SAMPLE_RATE_HZ // 20 * RECORDING_SAMPLE_TYPE.itemsize
PCM16_SAMPLE_BYTES = 2
PCM16_MAX = 32767
_SAMPLE_TYPE_BY_WIDTH = {1: np.uint8, 2: np.int16}
# The first byte an audio process writes. Anything else is an error message.
STARTED = b"\0"
START_LIMIT_SECONDS = 10.0
PROJECT_FOLDER = Path(__file__).parent.parent


class AudioError(Exception):
    pass


class VoiceRecorder:
    def __init__(self):
        self._blocks: list[bytes] = []

    def start(self) -> None:
        try:
            self._process = _start_audio_process("record")
        except AudioError as error:
            raise AudioError(f"Check that a microphone is plugged in and allowed. ({error})") from error
        self._reader = threading.Thread(target=self._keep_blocks, daemon=True)
        self._reader.start()

    def stop(self) -> bytes | None:
        self._process.kill()
        self._reader.join()
        self._process.wait()
        recorded = b"".join(self._blocks)
        samples = _to_samples(recorded)
        return encode_wav(samples.reshape((-1, RECORDING_CHANNELS))) if len(samples) else None

    @property
    def loudness(self) -> float:
        """The peak of the latest moment, from 0 to 1."""
        return min(1.0, float(np.abs(_to_samples(self._blocks[-1])).max(initial=0))) if self._blocks else 0.0

    def _keep_blocks(self) -> None:
        while block := self._process.stdout.read(RECORDING_READ_BYTES):
            self._blocks.append(block)


class VoicePlayer:
    """Plays one clip at a time."""

    def __init__(self):
        self._process: subprocess.Popen | None = None

    def play(self, wav_bytes: bytes) -> None:
        """Replaces the clip that is playing, and returns once this one starts."""
        self.stop()
        try:
            decode_wav(wav_bytes)
        # A damaged clip can also make `wave` raise a bare RuntimeError.
        except (wave.Error, EOFError, ValueError, RuntimeError) as error:
            raise AudioError("This voice clip is damaged.") from error
        try:
            self._process = _start_audio_process("play", wav_bytes)
        except AudioError as error:
            raise AudioError(f"Check that a speaker is plugged in. ({error})") from error

    def stop(self) -> None:
        if self._process is not None:
            self._process.kill()
            self._process.wait()
            self._process = None


def _start_audio_process(action: str, wav_bytes: bytes = b"") -> subprocess.Popen:
    process = subprocess.Popen(
        [sys.executable, "-m", "secure_p2p.audio_process", action],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        cwd=PROJECT_FOLDER,
    )
    # A sound card that never answers would otherwise freeze the window.
    time_limit = threading.Timer(START_LIMIT_SECONDS, process.kill)
    time_limit.start()
    try:
        process.stdin.write(wav_bytes)
        process.stdin.close()
    except OSError:
        pass  # The process ended early. Its output says why.
    first_byte = process.stdout.read(1)
    time_limit.cancel()
    if first_byte != STARTED:
        problem = (first_byte + process.stdout.read()).decode(errors="replace")
        process.kill()
        process.wait()
        raise AudioError(problem or "The sound card did not answer.")
    return process


def _to_samples(recorded: bytes) -> np.ndarray:
    """The last sample can be cut short when the recording is killed."""
    return np.frombuffer(recorded, RECORDING_SAMPLE_TYPE, len(recorded) // RECORDING_SAMPLE_TYPE.itemsize)


def encode_wav(samples: np.ndarray, sample_rate_hz: int = SAMPLE_RATE_HZ) -> bytes:
    """Takes float samples from -1 to 1, shaped (frames, channels)."""
    pcm = (np.clip(samples, -1.0, 1.0) * PCM16_MAX).astype("<i2")
    buffer = io.BytesIO()
    with wave.open(buffer, "wb") as wav_file:
        wav_file.setnchannels(pcm.shape[1] if pcm.ndim > 1 else 1)
        wav_file.setsampwidth(PCM16_SAMPLE_BYTES)
        wav_file.setframerate(sample_rate_hz)
        wav_file.writeframes(pcm.tobytes())
    return buffer.getvalue()


def decode_wav(wav_bytes: bytes) -> tuple[np.ndarray, int]:
    """Returns the samples, shaped (frames, channels), and the sample rate."""
    with wave.open(io.BytesIO(wav_bytes), "rb") as wav_file:
        channels = wav_file.getnchannels()
        sample_type = _SAMPLE_TYPE_BY_WIDTH.get(wav_file.getsampwidth(), np.float32)
        samples = np.frombuffer(wav_file.readframes(wav_file.getnframes()), dtype=sample_type)
        sample_rate_hz = wav_file.getframerate()
    return samples.reshape((-1, channels)), sample_rate_hz
