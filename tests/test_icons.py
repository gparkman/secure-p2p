import unittest

from secure_p2p.icons import draw_sound_bars

HEIGHT = 32


class SoundBarsTest(unittest.TestCase):
    def test_a_louder_moment_draws_a_taller_bar(self):
        heights = []
        for loudness in (0.0, 0.1, 0.5, 1.0):
            _, top, _, bottom = draw_sound_bars([loudness], HEIGHT).getchannel("A").getbbox()
            heights.append(bottom - top)
        self.assertEqual(heights, sorted(set(heights)))
        self.assertEqual(heights[-1], HEIGHT)


if __name__ == "__main__":
    unittest.main()
