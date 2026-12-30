import unittest
from unittest.mock import patch, mock_open
from io import StringIO
import getpass

import passguard


class TestPassGuard(unittest.TestCase):

    def test_length(self):
        self.assertEqual(passguard.check_length("abc123"), 24)

    def test_max_length(self):
        self.assertEqual(passguard.check_length("a" * 30), 60)

    def test_lowercase(self):
        self.assertTrue(passguard.has_lower("abc123"))

    def test_no_lowercase(self):
        self.assertFalse(passguard.has_lower("ABC123"))

    def test_uppercase(self):
        self.assertTrue(passguard.has_upper("Abc123"))

    def test_no_uppercase(self):
        self.assertFalse(passguard.has_upper("abc123"))

    def test_digit(self):
        self.assertTrue(passguard.has_digit("abc123"))

    def test_no_digit(self):
        self.assertFalse(passguard.has_digit("abcdef"))

    def test_symbol(self):
        self.assertTrue(passguard.has_symbol("abc@123"))

    def test_no_symbol(self):
        self.assertFalse(passguard.has_symbol("abc123"))

    def test_space_not_symbol(self):
        self.assertFalse(passguard.has_symbol("abc 123"))

    def test_common_password(self):
        self.assertEqual(passguard.calculate_score("password"), 0)

    def test_common_uppercase(self):
        self.assertEqual(passguard.calculate_score("PASSWORD"), 0)

    def test_short_password(self):
        self.assertEqual(passguard.calculate_score("Abc@123"), 49)

    def test_repeated_password(self):
        self.assertEqual(passguard.calculate_score("a" * 15), 49)

    def test_medium_password(self):
        self.assertEqual(passguard.calculate_score("CedarMoon7"), 70)

    def test_strong_password(self):
        self.assertEqual(
            passguard.calculate_score("Cedar!River7Moon"), 100
        )

    def test_weak_strength(self):
        self.assertEqual(passguard.check_strength(49), "Weak")

    def test_medium_strength(self):
        self.assertEqual(passguard.check_strength(50), "Medium")

    def test_strong_strength(self):
        self.assertEqual(passguard.check_strength(100), "Strong")

    def test_empty_length(self):
        self.assertEqual(passguard.check_length(""), 0)

    def test_very_long_password(self):
        self.assertEqual(passguard.check_length("A" * 1000), 60)

    def test_unicode_symbol(self):
        self.assertTrue(passguard.has_symbol("Hello£123"))

    def test_only_numbers(self):
        self.assertFalse(passguard.has_lower("123456"))

    def test_only_symbols(self):
        self.assertFalse(passguard.has_digit("@#$%^&"))

    def test_boundary_medium(self):
        self.assertEqual(passguard.check_strength(99), "Medium")

    def test_zero_score(self):
        self.assertEqual(passguard.check_strength(0), "Weak")

    def test_common_mixed_case(self):
        self.assertEqual(
            passguard.calculate_score("PaSsWoRd"), 0
        )

    def test_strong_no_suggestions(self):
        self.assertEqual(
            passguard.get_suggestions("Cedar!River7Moon"), []
        )

    def test_progress_bar_length(self):
        self.assertEqual(len(passguard.progress_bar(100)), 20)

    def test_red_color(self):
        self.assertEqual(
            passguard.get_color("Weak"),
            passguard.Fore.RED
        )

    def test_yellow_color(self):
        self.assertEqual(
            passguard.get_color("Medium"),
            passguard.Fore.YELLOW
        )

    def test_green_color(self):
        self.assertEqual(
            passguard.get_color("Strong"),
            passguard.Fore.GREEN
        )

    def test_missing_file(self):
        with patch("pathlib.Path.open",
                   side_effect=FileNotFoundError):
            with self.assertRaisesRegex(SystemExit, "not found"):
                passguard.load_common_passwords()

    def test_permission_error(self):
        with patch("pathlib.Path.open",
                   side_effect=PermissionError):
            with self.assertRaisesRegex(SystemExit, "Permission"):
                passguard.load_common_passwords()

    def test_empty_file(self):
        with patch("pathlib.Path.open", mock_open(read_data="")):
            with self.assertRaisesRegex(SystemExit, "empty"):
                passguard.load_common_passwords()

    def test_invalid_encoding(self):
        error = UnicodeDecodeError(
            "utf-8", b"\xff", 0, 1, "invalid"
        )
        with patch("pathlib.Path.open", side_effect=error):
            with self.assertRaisesRegex(SystemExit, "encoding"):
                passguard.load_common_passwords()

    def test_weak_suggestions(self):
        tips = passguard.get_suggestions("abc123")
        self.assertEqual(len(tips), 4)

    def test_missing_lowercase(self):
        tips = passguard.get_suggestions("ABC123")
        self.assertIn("Add at least one lowercase letter.", tips)

    def test_missing_digit(self):
        tips = passguard.get_suggestions("HelloWorld!")
        self.assertIn("Add at least one number.", tips)

    def test_repeated_suggestions(self):
        tips = passguard.get_suggestions("aaaaaa")
        self.assertIn("Avoid repeating the same characters.", tips)

    def test_main_weak(self):
        with patch("getpass.getpass", return_value="abc123"):
            with patch("sys.stdout", new=StringIO()) as output:
                passguard.main()
                self.assertIn("Weak", output.getvalue())
                self.assertNotIn("abc123", output.getvalue())

    def test_main_strong(self):
        with patch("getpass.getpass", return_value="Cedar!River7Moon"):
            with patch("sys.stdout", new=StringIO()) as output:
                passguard.main()
                self.assertIn("Strong", output.getvalue())
                self.assertIn("100/100", output.getvalue())

    def test_main_empty(self):
        with patch("getpass.getpass", return_value=""):
            with patch("sys.stdout", new=StringIO()) as output:
                passguard.main()
                self.assertIn("cannot be empty", output.getvalue())

    def test_main_invalid(self):
        with patch("getpass.getpass", return_value="abc\t123"):
            with patch("sys.stdout", new=StringIO()) as output:
                passguard.main()
                self.assertIn("Invalid characters", output.getvalue())

    def test_keyboard_interrupt(self):
        with patch("getpass.getpass", side_effect=KeyboardInterrupt):
            with patch("sys.stdout", new=StringIO()) as output:
                passguard.main()
                self.assertIn("cancelled", output.getvalue())

    def test_hidden_input_warning(self):
        with patch("getpass.getpass",
                   side_effect=getpass.GetPassWarning):
            with patch("sys.stdout", new=StringIO()) as output:
                passguard.main()
                self.assertIn("Hidden input unavailable", output.getvalue())

    def test_run_exit(self):
        with patch("passguard.main") as mock_main:
            with patch("builtins.input", side_effect=["n"]):
                passguard.run()
                mock_main.assert_called_once()

    def test_run_repeat(self):
        with patch("passguard.main") as mock_main:
            with patch("builtins.input", side_effect=["y", "n"]):
                passguard.run()
                self.assertEqual(mock_main.call_count, 2)

    def test_run_keyboard_interrupt(self):
        with patch("passguard.main"):
            with patch("builtins.input", side_effect=KeyboardInterrupt):
                with patch("sys.stdout", new=StringIO()) as output:
                    passguard.run()
                    self.assertIn("cancelled", output.getvalue())

    def test_run_eof_error(self):
        with patch("passguard.main"):
            with patch("builtins.input", side_effect=EOFError):
                with patch("sys.stdout", new=StringIO()) as output:
                    passguard.run()
                    self.assertIn("cancelled", output.getvalue())

    def test_mixed_block_is_weak(self):
        self.assertEqual(passguard.calculate_score("Aa1!" * 4), 49)

    def test_two_long_blocks(self):
        self.assertTrue(passguard.repeated_block("Orbit#17" * 2))

    def test_repeated_tip(self):
        self.assertIn("Replace repeated blocks with unrelated words.",
                      passguard.get_suggestions("Aa1!" * 4))

    def test_partial_repeat(self):
        self.assertFalse(passguard.repeated_block("Ab1!" * 3 + "Z"))

    def test_empty_block(self):
        self.assertFalse(passguard.repeated_block(""))

    def test_unicode_repeat(self):
        self.assertTrue(passguard.repeated_block("éZ4£" * 4))

    def test_common_beats_length(self):
        self.assertEqual(passguard.calculate_score("PASSWORD123456!"), 0)

    def test_no_echo(self):
        sample = "Demo!River2026#"
        with patch("getpass.getpass", return_value=sample):
            with patch("sys.stdout", new=StringIO()) as out:
                passguard.main()
                self.assertNotIn(sample, out.getvalue())

    def test_no_visible_retry_on_warning(self):
        with patch("getpass.getpass", side_effect=getpass.GetPassWarning):
            with patch("builtins.input") as prompt, patch("sys.stdout", new=StringIO()):
                passguard.run()
                prompt.assert_not_called()

    def test_eof_at_password(self):
        with patch("getpass.getpass", side_effect=EOFError):
            with patch("sys.stdout", new=StringIO()) as out:
                passguard.run()
                self.assertIn("cancelled", out.getvalue())

    def test_sample_ratings(self):
        for sample, score in [("abc123", 0), ("BlueSky42", 66), ("Demo!River2026#", 80)]:
            with self.subTest(sample=sample):
                self.assertEqual(passguard.calculate_score(sample), score)

    def test_score_bounds(self):
        for size in range(101):
            score = passguard.calculate_score(("ABc1!" * 21)[:size])
            self.assertTrue(0 <= score <= 100)


class WeekTwoTests(unittest.TestCase):
    def test_baseline_preserved(self):
        self.assertEqual(passguard.base_score("Demo!River2026#"), 100)

    def test_guide_example(self):
        sample = "Password2024!"
        self.assertEqual(set(passguard.detect_patterns(sample)), {"Common word", "Year"})
        self.assertEqual(passguard.check_strength(passguard.calculate_score(sample)), "Weak")

    def test_entropy(self):
        import math
        for sample, pool in [("abc", 26), ("A2", 36), ("aA1!", 94), ("a A1!", 95)]:
            with self.subTest(pool=pool):
                self.assertAlmostEqual(passguard.estimate_entropy(sample), len(sample)*math.log2(pool))

    def test_empty_entropy(self):
        self.assertEqual(passguard.estimate_entropy(""), 0)

    def test_uncased_text(self):
        self.assertEqual(passguard.estimate_entropy("山河"), 2)

    def test_sequences(self):
        for run in ["qWeR", "4321", "asdf", "zxcv", "dcba", "1234"]:
            with self.subTest(run=run):
                self.assertIn("Sequence", passguard.detect_patterns(run))

    def test_short_run(self):
        self.assertFalse(passguard.detect_patterns("aab12"))

    def test_repeated_run(self):
        self.assertIn("Repeated character", passguard.detect_patterns("Cloud!!!7"))

    def test_embedded_word(self):
        self.assertLess(passguard.calculate_score("R8!WeLcOmE-Mist9"), 50)

    def test_long_sequence_penalty(self):
        self.assertEqual(passguard.calculate_score("Cedar!River7qwer"), 80)

    def test_year(self):
        self.assertIn("Year", passguard.detect_patterns("X2004!"))

    def test_multiple_signals(self):
        self.assertLess(passguard.calculate_score("Cedar!River2004aaa"), 50)

    def test_report(self):
        with patch("getpass.getpass", return_value="Password2024!"), patch("sys.stdout", new=StringIO()) as out:
            passguard.main()
            report = out.getvalue()
            for label in ["bits", "Common word", "Year", "Weak"]:
                self.assertIn(label, report)
            self.assertNotIn("2024", report)


if __name__ == "__main__":
    unittest.main()
