import unittest

import numpy as np

from secure_p2p.audio import SAMPLE_RATE_HZ, decode_wav, encode_wav


class WavTest(unittest.TestCase):
    def test_round_trips_a_mono_recording(self):
        recording = np.linspace(-1.0, 1.0, 441, dtype=np.float32).reshape(-1, 1)
        samples, sample_rate_hz = decode_wav(encode_wav(recording))
        self.assertEqual(sample_rate_hz, SAMPLE_RATE_HZ)
        self.assertEqual(samples.dtype, np.int16)
        self.assertEqual(samples.tolist(), (recording[:, 0] * 32767).astype(np.int16).tolist())

    def test_clips_samples_outside_the_full_scale(self):
        samples, _ = decode_wav(encode_wav(np.array([[2.0], [-2.0]], dtype=np.float32)))
        self.assertEqual(samples.tolist(), [32767, -32767])

    def test_keeps_stereo_frames_together(self):
        stereo = np.array([[0.5, -0.5], [0.25, -0.25]], dtype=np.float32)
        samples, _ = decode_wav(encode_wav(stereo))
        self.assertEqual(samples.shape, (2, 2))


if __name__ == "__main__":
    unittest.main()
