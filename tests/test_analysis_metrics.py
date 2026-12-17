import tempfile
import unittest
from pathlib import Path

from analysis_metrics import analysis_metrics


class AnalysisMetricsTests(unittest.TestCase):
    def test_missing_empty_changed_and_unavailable_sources(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            self.assertTrue(all(item["value"] is None for item in analysis_metrics(directory, None)))
            (directory / "zeek").mkdir()
            intel = directory / "zeek/intel.log"
            intel.touch()
            self.assertEqual(analysis_metrics(directory, None)[1]["value"], 0)
            intel.write_text(
                '{"seen.indicator":"example.org"}\n'
                '{"seen.indicator":"example.org"}\n'
                '{"seen.indicator":"example.net"}\n'
            )
            self.assertEqual(analysis_metrics(directory, None)[1]["value"], 2)
            manifest = {"stages": {"zeek": {"status": "failed"}}}
            self.assertIsNone(analysis_metrics(directory, manifest)[1]["value"])

    def test_http_counts_both_directions_and_joins_files(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            (directory / "zeek").mkdir()
            (directory / "zeek/http.log").write_text(
                '{"resp_fuids":["a"],"orig_fuids":["b","missing"]}\n'
            )
            (directory / "zeek/files.log").write_text(
                '{"fuid":"a","source":"HTTP"}\n'
                '{"fuid":"b","source":"HTTP"}\n'
            )
            self.assertEqual(analysis_metrics(directory, None)[4]["value"], 2)


if __name__ == "__main__":
    unittest.main()
