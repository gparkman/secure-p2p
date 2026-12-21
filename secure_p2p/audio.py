import io
import wave

import numpy as np
import sounddevice as sd

SAMPLE_RATE_HZ = 44_100
RECORDING_CHANNELS = 1
PCM16_SAMPLE_BYTES = 2
PCM16_MAX = 32767
_SAMPLE_TYPE_BY_WIDTH = {1: np.uint8, 2: np.int16}


class AudioError(Exception):
    pass


class VoiceRecorder:
    def __init__(self):
        self._blocks: list[np.ndarray] = []
        self._stream: sd.InputStream | None = None

    def start(self) -> None:
        self._blocks = []
        try:
            self._stream = sd.InputStream(
                samplerate=SAMPLE_RATE_HZ, channels=RECORDING_CHANNELS, callback=self._keep_block
            )
            self._stream.start()
        except sd.PortAudioError as error:
            raise AudioError(f"Could not open microphone: {error}") from error

    def stop(self) -> bytes | None:
        self._stream.stop()
        self._stream.close()
        self._stream = None
        if not self._blocks:
            return None
        return encode_wav(np.concatenate(self._blocks))

    def _keep_block(self, block: np.ndarray, frame_count, time_info, status) -> None:
        self._blocks.append(block.copy())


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
    with wave.open(io.BytesIO(wav_bytes), "rb") as wav_file:
        channels = wav_file.getnchannels()
        sample_type = _SAMPLE_TYPE_BY_WIDTH.get(wav_file.getsampwidth(), np.float32)
        samples = np.frombuffer(wav_file.readframes(wav_file.getnframes()), dtype=sample_type)
        sample_rate_hz = wav_file.getframerate()
    if channels > 1:
        samples = samples.reshape((-1, channels))
    return samples, sample_rate_hz


def play_wav(wav_bytes: bytes) -> None:
    """Blocks until the clip ends, so call it off the UI thread."""
    try:
        samples, sample_rate_hz = decode_wav(wav_bytes)
        sd.play(samples, sample_rate_hz)
        sd.wait()
    except (wave.Error, EOFError, ValueError, sd.PortAudioError) as error:
        raise AudioError(str(error)) from error
