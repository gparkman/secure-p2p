import unittest

import numpy as np

from secure_p2p.audio import SAMPLE_RATE_HZ, decode_wav, encode_wav
from secure_p2p.audio_process import ClipPlayer


class WavTest(unittest.TestCase):
    def test_round_trips_a_mono_recording(self):
        recording = np.linspace(-1.0, 1.0, 441, dtype=np.float32).reshape(-1, 1)
        samples, sample_rate_hz = decode_wav(encode_wav(recording))
        self.assertEqual(sample_rate_hz, SAMPLE_RATE_HZ)
        self.assertEqual(samples.dtype, np.int16)
        self.assertEqual(samples.tolist(), (recording * 32767).astype(np.int16).tolist())

    def test_clips_samples_outside_the_full_scale(self):
        samples, _ = decode_wav(encode_wav(np.array([[2.0], [-2.0]], dtype=np.float32)))
        self.assertEqual(samples.tolist(), [[32767], [-32767]])

    def test_keeps_stereo_frames_together(self):
        stereo = np.array([[0.5, -0.5], [0.25, -0.25]], dtype=np.float32)
        samples, _ = decode_wav(encode_wav(stereo))
        self.assertEqual(samples.shape, (2, 2))


class ClipPlayerTest(unittest.TestCase):
    def test_silence_follows_the_clip_for_as_long_as_the_stream_runs(self):
        for sample_type, silence in ((np.int16, 0), (np.uint8, 128)):
            with self.subTest(sample_type=sample_type):
                fill = ClipPlayer(np.array([[1], [2], [3]], dtype=sample_type))
                played = []
                for _ in range(3):
                    output = np.full((2, 1), 99, dtype=sample_type)
                    fill(output, 2, None, None)
                    played += output[:, 0].tolist()
                self.assertEqual(played, [1, 2, 3, silence, silence, silence])


if __name__ == "__main__":
    unittest.main()
