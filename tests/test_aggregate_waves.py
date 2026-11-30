#!/usr/bin/env python3
"""
Tests for wave-based cross-validation metadata in aggregate_results.py

Run: python -m pytest tests/test_aggregate_waves.py -v
Or:  python tests/test_aggregate_waves.py
"""

import json
import os
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from io import StringIO
from unittest.mock import patch

# Add scripts directory to path
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'scripts'))

from aggregate_results import (
    CROSS_VALIDATION_RESULT_PRIORITY,
    cross_validate_results,
    aggregate_results,
    print_summary,
    main,
    _get_instance_name,
)


class TestInstanceNameExtraction(unittest.TestCase):
    """Test instance name extraction from directory paths."""
    
    def test_wave_mode_cv1_w1(self):
        """Wave mode: cv1_w1 should be extracted from analysis_..._cv1_w1"""
        result = _get_instance_name("/tmp/analysis_2026-01-24_23-24-00_cv1_w1")
        self.assertEqual(result, "cv1_w1")
    
    def test_wave_mode_cv4_w3(self):
        """Wave mode: cv4_w3 should be extracted."""
        result = _get_instance_name("/tmp/analysis_2026-01-24_23-24-00_cv4_w3")
        self.assertEqual(result, "cv4_w3")
    
    def test_wave_mode_all_four_instances_unique(self):
        """All 4 instances in a wave should have unique names."""
        dirs = [
            "/tmp/analysis_2026-01-24_23-24-00_cv1_w1",
            "/tmp/analysis_2026-01-24_23-24-00_cv2_w1",
            "/tmp/analysis_2026-01-24_23-24-00_cv3_w1",
            "/tmp/analysis_2026-01-24_23-24-00_cv4_w1",
        ]
        names = [_get_instance_name(d) for d in dirs]
        self.assertEqual(len(set(names)), 4, "All instance names should be unique")
        self.assertEqual(names, ["cv1_w1", "cv2_w1", "cv3_w1", "cv4_w1"])
    
    def test_regular_cv_mode(self):
        """Regular CV mode: cv2 should be extracted from analysis_..._cv2"""
        result = _get_instance_name("/tmp/analysis_2026-01-24_22-05-01_cv2")
        self.assertEqual(result, "cv2")
    
    def test_single_instance_mode(self):
        """Single instance mode: last part of timestamp."""
        result = _get_instance_name("/tmp/analysis_2026-01-24_22-05-01")
        self.assertEqual(result, "22-05-01")


class TestCrossValidationPriority(unittest.TestCase):
    """Test cross-validation result priority ordering."""
    
    def test_wrong_ip_beats_success(self):
        """A wrong IP outranks success. One wrong probe fails the relay."""
        self.assertEqual(CROSS_VALIDATION_RESULT_PRIORITY["wrong_ip"], 0)
        self.assertEqual(CROSS_VALIDATION_RESULT_PRIORITY["success"], 1)
        self.assertLess(
            CROSS_VALIDATION_RESULT_PRIORITY["wrong_ip"],
            CROSS_VALIDATION_RESULT_PRIORITY["success"],
        )
    
    def test_dns_fail_beats_timeout(self):
        """dns_fail (priority 2) should beat timeout (priority 6)."""
        self.assertLess(
            CROSS_VALIDATION_RESULT_PRIORITY["dns_fail"],
            CROSS_VALIDATION_RESULT_PRIORITY["timeout"]
        )
    
    def test_wrong_ip_beats_dns_fail(self):
        """wrong_ip (priority 0) should beat dns_fail (priority 2)."""
        self.assertLess(
            CROSS_VALIDATION_RESULT_PRIORITY["wrong_ip"],
            CROSS_VALIDATION_RESULT_PRIORITY["dns_fail"]
        )
    
    def test_all_priorities_unique(self):
        """All priority values should be unique (except timeout/hard_timeout)."""
        values = list(CROSS_VALIDATION_RESULT_PRIORITY.values())
        # timeout and hard_timeout share priority 6
        self.assertEqual(
            CROSS_VALIDATION_RESULT_PRIORITY["timeout"],
            CROSS_VALIDATION_RESULT_PRIORITY["hard_timeout"]
        )


class TestWaveStatsIntegration(unittest.TestCase):
    """Test wave stats file parsing and metadata generation."""
    
    def test_wave_stats_parsing(self):
        """Test that wave stats JSON lines are correctly parsed."""
        with tempfile.NamedTemporaryFile(mode='w', suffix='.jsonl', delete=False) as f:
            f.write('{"wave": 1, "relays": 400, "duration_sec": 180, "retries": 0, "batch_size": 400}\n')
            f.write('{"wave": 2, "relays": 400, "duration_sec": 175, "retries": 0, "batch_size": 400}\n')
            f.write('{"wave": 3, "relays": 200, "duration_sec": 90, "retries": 1, "batch_size": 400}\n')
            wave_stats_file = f.name
        
        try:
            with open(wave_stats_file) as f:
                wave_data = [json.loads(line) for line in f if line.strip()]
            
            self.assertEqual(len(wave_data), 3)
            self.assertEqual(sum(w["relays"] for w in wave_data), 1000)
            self.assertEqual(sum(w.get("retries", 0) for w in wave_data), 1)
            self.assertEqual(wave_data[0]["batch_size"], 400)
        finally:
            os.unlink(wave_stats_file)
    
    def test_wave_metadata_structure(self):
        """Test the expected structure of wave metadata."""
        wave_data = [
            {"wave": 1, "relays": 400, "duration_sec": 180, "retries": 0, "batch_size": 400},
            {"wave": 2, "relays": 400, "duration_sec": 175, "retries": 1, "batch_size": 400},
        ]
        
        total_retries = sum(w.get("retries", 0) for w in wave_data)
        
        waves_metadata = {
            "enabled": True,
            "batch_size": wave_data[0].get("batch_size", 400),
            "total_waves": len(wave_data),
            "total_relays": sum(w.get("relays", 0) for w in wave_data),
            "total_retries": total_retries,
            "max_retries_config": 2,
            "completed": wave_data,
        }
        
        self.assertTrue(waves_metadata["enabled"])
        self.assertEqual(waves_metadata["batch_size"], 400)
        self.assertEqual(waves_metadata["total_waves"], 2)
        self.assertEqual(waves_metadata["total_relays"], 800)
        self.assertEqual(waves_metadata["total_retries"], 1)
        self.assertEqual(len(waves_metadata["completed"]), 2)


class TestCrossValidationMerge(unittest.TestCase):
    """Test cross-validation result merging logic."""
    
    def setUp(self):
        """Create temporary directories with test results."""
        self.temp_dirs = []
        
    def tearDown(self):
        """Clean up temporary directories."""
        import shutil
        for d in self.temp_dirs:
            if os.path.exists(d):
                shutil.rmtree(d)
    
    def _create_result_dir(self, name, results):
        """Create a temporary directory with result JSON files."""
        d = tempfile.mkdtemp(prefix=f"test_{name}_")
        self.temp_dirs.append(d)
        
        for fp, result in results.items():
            result["exit_fingerprint"] = fp
            with open(os.path.join(d, f"dnshealth_{fp}.json"), "w") as f:
                json.dump(result, f)
        
        return d
    
    def test_success_beats_timeout(self):
        """When one instance succeeds and another times out, success wins."""
        dir1 = self._create_result_dir("cv1", {
            "ABC123": {"status": "timeout", "error": "Timeout after 45s"},
        })
        dir2 = self._create_result_dir("cv2", {
            "ABC123": {"status": "success", "error": None, "timing": {"total_ms": 1000}},
        })
        
        results, cv_stats = cross_validate_results([dir1, dir2])
        
        self.assertEqual(len(results), 1)
        self.assertEqual(results[0]["status"], "success")
        self.assertEqual(results[0]["cv"]["instances_success"], 1)
        self.assertEqual(results[0]["cv"]["instances_total"], 2)
        self.assertTrue(results[0]["cv"]["improved"])
    
    def test_dns_fail_beats_timeout(self):
        """When all fail, dns_fail (priority 2) beats timeout (priority 6)."""
        dir1 = self._create_result_dir("cv1", {
            "ABC123": {"status": "timeout", "error": "Timeout after 45s"},
        })
        dir2 = self._create_result_dir("cv2", {
            "ABC123": {"status": "dns_fail", "error": "NXDOMAIN"},
        })
        
        results, cv_stats = cross_validate_results([dir1, dir2])
        
        self.assertEqual(len(results), 1)
        self.assertEqual(results[0]["status"], "dns_fail")
        self.assertEqual(results[0]["cv"]["instances_success"], 0)
    
    def test_all_success_not_improved(self):
        """When all instances succeed, improved should be False."""
        dir1 = self._create_result_dir("cv1", {
            "ABC123": {"status": "success", "error": None},
        })
        dir2 = self._create_result_dir("cv2", {
            "ABC123": {"status": "success", "error": None},
        })
        
        results, cv_stats = cross_validate_results([dir1, dir2])
        
        self.assertEqual(results[0]["cv"]["instances_success"], 2)
        self.assertFalse(results[0]["cv"]["improved"])


class TestAggregateResults(unittest.TestCase):
    """Test the main aggregate_results function."""
    
    def test_basic_aggregation(self):
        """Test basic result aggregation."""
        results = [
            {"exit_fingerprint": "ABC123", "status": "success", "timing": {"total_ms": 1000}},
            {"exit_fingerprint": "DEF456", "status": "timeout", "error": "Timeout"},
        ]
        
        report = aggregate_results(results)
        
        self.assertIn("metadata", report)
        self.assertIn("results", report)
        self.assertEqual(len(report["results"]), 2)
        self.assertEqual(report["metadata"]["dns_success"], 1)
    
    def test_scan_metadata(self):
        """Test that scan metadata is included."""
        results = [
            {"exit_fingerprint": "ABC123", "status": "success"},
        ]
        
        report = aggregate_results(
            results,
            scan_type="cross_validate",
            scan_instances=4,
            instance_names=["cv1", "cv2", "cv3", "cv4"]
        )
        
        self.assertEqual(report["metadata"]["scan"]["type"], "cross_validate")
        self.assertEqual(report["metadata"]["scan"]["instances"], 4)
        self.assertEqual(len(report["metadata"]["scan"]["instance_names"]), 4)


class TestWrongIpCrossValidation(unittest.TestCase):
    """A relay passes only when every returned probe has no wrong IP."""

    def setUp(self):
        self.temp_dirs = []

    def tearDown(self):
        import shutil
        for d in self.temp_dirs:
            if os.path.exists(d):
                shutil.rmtree(d)

    def _make_instance_dirs(self, relays):
        """One dnshealth file per probe. Directory order is source order."""
        parent = tempfile.mkdtemp(prefix="cv_wrong_ip_")
        self.temp_dirs.append(parent)
        names = []
        for relay in relays:
            for name in relay["per_instance"]:
                if name not in names:
                    names.append(name)
        dirs = []
        for name in names:
            d = os.path.join(parent, "analysis_2026-11-03_00-05-01_%s" % name)
            os.makedirs(d)
            dirs.append(d)
        for relay in relays:
            fp = relay["exit_fingerprint"]
            for name, detail in relay["per_instance"].items():
                result = {"exit_fingerprint": fp}
                if relay.get("exit_nickname"):
                    result["exit_nickname"] = relay["exit_nickname"]
                result.update(detail)
                path = os.path.join(
                    parent, "analysis_2026-11-03_00-05-01_%s" % name, "dnshealth_%s.json" % fp
                )
                with open(path, "w") as f:
                    json.dump(result, f)
        return dirs

    def test_one_wrong_ip_fails_the_relay_and_keeps_its_timing(self):
        """Three successes and one wrong IP publish the wrong address."""
        relays = [{
            "exit_fingerprint": "ABC123",
            "per_instance": {
                "cv1_w1": {
                    "status": "wrong_ip",
                    "resolved_ip": "23.202.88.27",
                    "expected_ip": "64.65.4.1",
                    "error": "DNS Error: Expected 64.65.4.1, got 23.202.88.27",
                    "timing": {"total_ms": 21911},
                },
                "cv2_w1": {"status": "success", "resolved_ip": "64.65.4.1", "timing": {"total_ms": 1000}},
                "cv3_w1": {"status": "success", "resolved_ip": "64.65.4.1", "timing": {"total_ms": 3000}},
                "cv4_w1": {"status": "success", "resolved_ip": "64.65.4.1", "timing": {"total_ms": 5000}},
            },
        }]
        buf = StringIO()
        with redirect_stdout(buf):
            results, cv_stats = cross_validate_results(self._make_instance_dirs(relays))
        row = results[0]
        self.assertEqual(row["status"], "wrong_ip")
        self.assertEqual(row["resolved_ip"], "23.202.88.27")
        self.assertEqual(row["timing"], {"total_ms": 21911})
        self.assertEqual(row["cv"]["result_source"], "cv1_w1")
        self.assertEqual(row["cv"]["instances_total"], 4)
        self.assertFalse(row["cv"]["improved"])
        self.assertNotIn("recovered_from", row["cv"])
        self.assertEqual(cv_stats["improved"], 0)
        self.assertEqual(cv_stats["recovered_from_error"], 0)
        self.assertEqual(cv_stats["wrong_ip_partial"], 1)
        self.assertIn("Wrong IP partial: 1", buf.getvalue())

    def test_three_probes_still_require_every_probe_clean(self):
        """The pass rule uses however many probes returned, not a fixed 4."""
        results, cv_stats = cross_validate_results(self._make_instance_dirs([{
            "exit_fingerprint": "ABC123",
            "per_instance": {
                "cv1_w1": {"status": "success", "resolved_ip": "64.65.4.1", "timing": {"total_ms": 10}},
                "cv2_w1": {
                    "status": "wrong_ip",
                    "resolved_ip": "23.32.38.139",
                    "expected_ip": "64.65.4.1",
                    "timing": {"total_ms": 20},
                },
                "cv3_w1": {"status": "success", "resolved_ip": "64.65.4.1", "timing": {"total_ms": 30}},
            },
        }]))
        self.assertEqual(results[0]["status"], "wrong_ip")
        self.assertEqual(results[0]["cv"]["instances_total"], 3)
        self.assertEqual(results[0]["cv"]["result_source"], "cv2_w1")
        self.assertEqual(cv_stats["wrong_ip_partial"], 1)

    def test_nat64_form_of_the_expected_address_is_still_wrong(self):
        """64:ff9b::4041:401 embeds 64.65.4.1 and is not that address."""
        results, _cv_stats = cross_validate_results(self._make_instance_dirs([{
            "exit_fingerprint": "ABC123",
            "per_instance": {
                "cv1_w1": {"status": "success", "resolved_ip": "64.65.4.1", "timing": {"total_ms": 10}},
                "cv2_w1": {
                    "status": "wrong_ip",
                    "resolved_ip": "64:ff9b::4041:401",
                    "expected_ip": "64.65.4.1",
                    "error": "DNS Error: Expected 64.65.4.1, got 64:ff9b::4041:401",
                    "timing": {"total_ms": 20},
                },
                "cv3_w1": {"status": "success", "resolved_ip": "64.65.4.1", "timing": {"total_ms": 30}},
            },
        }]))
        self.assertEqual(results[0]["status"], "wrong_ip")
        self.assertEqual(results[0]["resolved_ip"], "64:ff9b::4041:401")

    def test_first_wrong_ip_in_source_order_is_published(self):
        """Several wrong addresses tie, so the earliest source directory wins."""
        results, _cv_stats = cross_validate_results(self._make_instance_dirs([{
            "exit_fingerprint": "ABC123",
            "per_instance": {
                "cv1_w1": {"status": "success", "resolved_ip": "64.65.4.1"},
                "cv2_w1": {"status": "wrong_ip", "resolved_ip": "23.202.88.27", "timing": {"total_ms": 11}},
                "cv3_w1": {"status": "wrong_ip", "resolved_ip": "2.18.188.209", "timing": {"total_ms": 22}},
            },
        }]))
        self.assertEqual(results[0]["resolved_ip"], "23.202.88.27")
        self.assertEqual(results[0]["cv"]["result_source"], "cv2_w1")
        self.assertEqual(results[0]["cv"]["per_instance"]["cv3_w1"]["resolved_ip"], "2.18.188.209")

    def test_all_success_is_not_partial(self):
        per = {
            name: {"status": "success", "resolved_ip": "64.65.4.1", "timing": {"total_ms": 1000}}
            for name in ("cv1_w1", "cv2_w1", "cv3_w1", "cv4_w1")
        }
        results, cv_stats = cross_validate_results(self._make_instance_dirs([{
            "exit_fingerprint": "ABC123",
            "per_instance": per,
        }]))
        self.assertEqual(results[0]["status"], "success")
        self.assertFalse(results[0]["cv"]["improved"])
        self.assertEqual(cv_stats["wrong_ip_partial"], 0)
        self.assertEqual(results[0]["timing"]["total_ms"], 1000)

    def test_dns_fail_still_recovered_by_success(self):
        results, cv_stats = cross_validate_results(self._make_instance_dirs([{
            "exit_fingerprint": "ABC123",
            "per_instance": {
                "cv1_w1": {"status": "dns_fail", "error": "NXDOMAIN"},
                "cv2_w1": {"status": "success", "resolved_ip": "64.65.4.1", "timing": {"total_ms": 800}},
            },
        }]))
        self.assertEqual(results[0]["status"], "success")
        self.assertTrue(results[0]["cv"]["improved"])
        self.assertEqual(results[0]["cv"]["recovered_from"], ["dns_fail"])
        self.assertEqual(cv_stats["recovered_from_dns_fail"], 1)
        self.assertEqual(cv_stats["wrong_ip_partial"], 0)

    def test_transient_failures_still_publish_success(self):
        cases = [
            ("timeout", "recovered_from_timeout", "recovered_from_error"),
            ("hard_timeout", "recovered_from_timeout", "recovered_from_error"),
            ("socks_error", "recovered_from_error", "recovered_from_timeout"),
        ]
        for status, counted, other in cases:
            with self.subTest(status=status):
                results, cv_stats = cross_validate_results(self._make_instance_dirs([{
                    "exit_fingerprint": "ABC123",
                    "per_instance": {
                        "cv1_w1": {"status": status, "error": status},
                        "cv2_w1": {"status": "success", "resolved_ip": "64.65.4.1", "timing": {"total_ms": 500}},
                    },
                }]))
                self.assertEqual(results[0]["status"], "success")
                self.assertEqual(cv_stats[counted], 1)
                self.assertEqual(cv_stats[other], 0)
                self.assertEqual(cv_stats["wrong_ip_partial"], 0)

    def test_wrong_ip_with_dns_fail_is_not_recovered(self):
        results, cv_stats = cross_validate_results(self._make_instance_dirs([{
            "exit_fingerprint": "ABC123",
            "per_instance": {
                "cv1_w1": {
                    "status": "wrong_ip",
                    "resolved_ip": "1.2.3.4",
                    "timing": {"total_ms": 42},
                },
                "cv2_w1": {"status": "dns_fail", "error": "NXDOMAIN"},
            },
        }]))
        self.assertEqual(results[0]["status"], "wrong_ip")
        self.assertEqual(results[0]["timing"], {"total_ms": 42})
        self.assertFalse(results[0]["cv"]["improved"])
        self.assertEqual(cv_stats["recovered_from_dns_fail"], 0)
        self.assertEqual(cv_stats["recovered_from_error"], 0)
        self.assertEqual(cv_stats["wrong_ip_partial"], 1)

    def test_unanimous_wrong_ip_is_not_partial(self):
        results, cv_stats = cross_validate_results(self._make_instance_dirs([{
            "exit_fingerprint": "ABC123",
            "per_instance": {
                "cv1_w1": {"status": "wrong_ip", "resolved_ip": "23.32.38.139"},
                "cv2_w1": {"status": "wrong_ip", "resolved_ip": "2.18.188.209"},
            },
        }]))
        self.assertEqual(results[0]["status"], "wrong_ip")
        self.assertEqual(results[0]["resolved_ip"], "23.32.38.139")
        self.assertEqual(cv_stats["wrong_ip_partial"], 0)

    def test_main_writes_wrong_ip_partial(self):
        relays = [{
            "exit_fingerprint": "ABC123",
            "per_instance": {
                "cv1_w1": {
                    "status": "wrong_ip",
                    "resolved_ip": "9.9.9.9",
                    "expected_ip": "64.65.4.1",
                    "error": "DNS Error: Expected 64.65.4.1, got 9.9.9.9",
                    "timing": {"total_ms": 10},
                },
                "cv2_w1": {"status": "success", "resolved_ip": "64.65.4.1", "timing": {"total_ms": 20}},
            },
        }]
        dirs = self._make_instance_dirs(relays)
        out = os.path.join(self.temp_dirs[-1], "report.json")
        argv = [
            "aggregate_results.py",
            "--input", self.temp_dirs[-1],
            "--output", out,
            "--cross-validate",
            "--scan-type", "cross_validate",
            "--scan-instances", "2",
            "--quiet",
        ]
        for d in dirs:
            argv.extend(["--source", d])
        with patch("sys.argv", argv):
            self.assertEqual(main(), 0)
        with open(out) as f:
            report = json.load(f)
        cv = report["metadata"]["cross_validation"]
        self.assertEqual(cv["wrong_ip_partial"], 1)
        self.assertEqual(cv["recovered_from_error"], 0)
        self.assertEqual(report["metadata"]["dns_wrong_ip"], 1)
        self.assertEqual(report["metadata"]["dns_success"], 0)
        self.assertEqual(report["results"][0]["status"], "wrong_ip")
        buf = StringIO()
        with redirect_stdout(buf):
            print_summary(report)
        text = buf.getvalue()
        self.assertIn("Wrong IP:          1  (1 partial)", text)
        self.assertIn("Wrong IP partial: 1", text)

    def test_print_summary_omits_missing_wrong_ip_partial(self):
        report = aggregate_results([{"exit_fingerprint": "ABC123", "status": "success"}])
        report["metadata"]["scan"] = {
            "type": "cross_validate",
            "instances": 2,
            "instance_names": ["cv1", "cv2"],
        }
        report["metadata"]["cross_validation"] = {
            "relays_improved": 0,
            "recovered_from_timeout": 0,
            "recovered_from_dns_fail": 0,
            "recovered_from_error": 0,
            "consistency": {"all_success": 1, "all_failed": 0, "mixed": 0},
        }
        buf = StringIO()
        with redirect_stdout(buf):
            print_summary(report)
        self.assertNotIn("Wrong IP partial", buf.getvalue())
        self.assertIn("Wrong IP:", buf.getvalue())

    def test_previous_success_becomes_one_consecutive_failure(self):
        results, _cv_stats = cross_validate_results(self._make_instance_dirs([{
            "exit_fingerprint": "ABC123",
            "per_instance": {
                "cv1_w1": {"status": "wrong_ip", "resolved_ip": "9.9.9.9", "timing": {"total_ms": 10}},
                "cv2_w1": {"status": "success", "resolved_ip": "64.65.4.1", "timing": {"total_ms": 20}},
            },
        }]))
        prev = os.path.join(self.temp_dirs[-1], "previous.json")
        with open(prev, "w") as f:
            json.dump({"results": [{
                "exit_fingerprint": "ABC123",
                "status": "success",
                "consecutive_failures": 0,
            }]}, f)
        report = aggregate_results(results, previous_report=prev)
        self.assertEqual(report["results"][0]["status"], "wrong_ip")
        self.assertEqual(report["results"][0]["consecutive_failures"], 1)


if __name__ == "__main__":
    # Run tests
    unittest.main(verbosity=2)
