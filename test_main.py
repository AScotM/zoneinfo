import unittest
import base64
import pathlib
import tempfile
import main

class Tests(unittest.TestCase):
    def test_tzif(self):
        data = pathlib.Path('/usr/share/zoneinfo/Etc/UTC').read_bytes()
        self.assertGreater(main.parse_tzif(base64.b64encode(data).decode())['type_count'], 0)

    def test_invalid_tzif(self):
        with self.assertRaises(ValueError):
            main.parse_tzif('AAAA')

    def test_terminal(self):
        self.assertEqual(main.safe_text('a\x1bb'), 'a?b')

    def test_atomic(self):
        with tempfile.TemporaryDirectory() as d:
            path = pathlib.Path(d)/'report'
            main.atomic_write(path,'hello')
            self.assertEqual(path.read_text(),'hello')

    def test_metrics_unknown(self):
        self.assertNotIn('synchronized',main.prometheus_report([main.Host('localhost')]))

if __name__ == '__main__':
    unittest.main()
