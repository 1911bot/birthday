import base64
from contextlib import redirect_stderr, redirect_stdout
from datetime import date, datetime, timezone
from email.parser import BytesParser
from email.policy import default as EMAIL_POLICY
import io
import json
import os
from pathlib import Path
import smtplib
import tempfile
import unittest
from unittest.mock import patch

import birthday_reminder as app


PASSWORD = "test-password-for-unit-tests"


def sample_data():
    return {
        "birthdays": [
            ["测试同学甲", "0101"],
            ["测试同学乙", "01-01"],
            ["测试同学丙", "0229"],
            ["未知甲", "NULL"],
            ["未知乙", None],
            ["未知丙", ""],
        ],
        "recipients": ["first@example.com", "second@example.com", "first@example.com"],
    }


class ConfigTests(unittest.TestCase):
    def test_formats_unknown_values_and_duplicate_recipients(self):
        config = app.parse_config(sample_data())
        group = config.groups[0]
        self.assertEqual(group.name, "默认")
        self.assertEqual(group.people[0].birthday, (1, 1))
        self.assertEqual(group.people[1].birthday, (1, 1))
        self.assertTrue(all(p.birthday is None for p in group.people[3:]))
        self.assertEqual(group.recipients, ("first@example.com", "second@example.com"))

    def test_legacy_sender_pool_is_ignored_without_affecting_people_or_recipients(self):
        data = sample_data()
        expected = app.parse_config(data)
        data["senders"] = ["legacy@temporary.example"]
        self.assertEqual(app.parse_config(data), expected)

    def test_groups_have_independent_birthday_lists_and_recipients(self):
        config = app.parse_config({"groups": [
            {"name": "我的朋友", "birthdays": [["朋友甲", "0101"]], "recipients": ["me@example.com"]},
            {"name": "同学", "birthdays": [["同学乙", "0202"]], "recipients": ["class@example.com"]},
        ]})
        self.assertEqual([group.name for group in config.groups], ["我的朋友", "同学"])
        self.assertEqual(config.groups[0].people, (app.Person("朋友甲", (1, 1)),))
        self.assertEqual(config.groups[0].recipients, ("me@example.com",))
        self.assertEqual(config.groups[1].people, (app.Person("同学乙", (2, 2)),))
        self.assertEqual(config.groups[1].recipients, ("class@example.com",))

    def test_groups_can_have_empty_birthday_lists(self):
        config = app.parse_config({"groups": [
            {"name": "以后再填", "birthdays": [], "recipients": ["me@example.com"]},
        ]})
        self.assertEqual(config.groups[0].people, ())

    def test_invalid_group_shapes_and_duplicate_names_are_rejected(self):
        invalid = (
            {}, {"groups": []}, {"groups": "not-a-list"},
            {"groups": [{"name": "甲", "birthdays": [], "recipients": []}]},
            {"groups": [{"name": "甲", "birthdays": None, "recipients": ["me@example.com"]}]},
            {"groups": [{"name": "甲", "birthdays": [], "recipients": ["bad"]}]},
            {"groups": [
                {"name": "我的朋友", "birthdays": [], "recipients": ["me@example.com"]},
                {"name": " 我的朋友 ", "birthdays": [], "recipients": ["other@example.com"]},
            ]},
            {"groups": [{"name": "甲", "birthdays": [], "recipients": ["me@example.com"]}],
             "recipients": ["legacy@example.com"]},
        )
        for data in invalid:
            with self.subTest(data=data), self.assertRaises(app.ReminderError):
                app.parse_config(data)

    def test_group_names_are_required_and_single_line(self):
        for name in (None, "", "  ", "friends\nprivate@example.com", 5):
            data = {"groups": [{"name": name, "birthdays": [], "recipients": ["me@example.com"]}]}
            with self.subTest(name=name), self.assertRaises(app.ReminderError):
                app.parse_config(data)

    def test_invalid_dates_are_rejected_without_echoing_names(self):
        for value in ("0230", "1301", "0001", "2026-01-01", 101):
            with self.subTest(value=value):
                data = sample_data()
                data["birthdays"] = [["private-name", value]]
                with self.assertRaises(app.ReminderError) as error:
                    app.parse_config(data)
                self.assertNotIn("private-name", str(error.exception))

    def test_empty_or_invalid_recipients_are_rejected(self):
        for recipients in ([], ["bad-address"], ["user@example.com\r\nBcc: x@example.com"], [None]):
            with self.subTest(recipients=recipients):
                data = sample_data()
                data["recipients"] = recipients
                with self.assertRaises(app.ReminderError):
                    app.parse_config(data)


class CryptoTests(unittest.TestCase):
    def setUp(self):
        self.data = sample_data()
        self.envelope = app.encrypt_config(self.data, PASSWORD)

    def test_round_trip_keeps_names_dates_and_recipients(self):
        config = app.decrypt_config(self.envelope, PASSWORD)
        self.assertEqual(config, app.parse_config(self.data))
        ciphertext_text = json.dumps(self.envelope, ensure_ascii=False)
        self.assertNotIn("测试同学甲", ciphertext_text)
        self.assertNotIn("first@example.com", ciphertext_text)

    def test_group_names_birthdays_and_recipients_are_encrypted_together(self):
        self.data = {"groups": [
            {"name": "我的朋友", "birthdays": [["朋友甲", "0101"]], "recipients": ["me@example.com"]},
            {"name": "同学", "birthdays": [["同学乙", "0202"]], "recipients": ["class@example.com"]},
        ]}
        envelope = app.encrypt_config(self.data, PASSWORD)
        restored = app.decrypt_config(envelope, PASSWORD)
        self.assertEqual(restored, app.parse_config(self.data))
        encoded = json.dumps(envelope, ensure_ascii=False)
        for private_value in ("我的朋友", "朋友甲", "me@example.com", "同学乙", "class@example.com"):
            self.assertNotIn(private_value, encoded)

    def test_wrong_password_fails(self):
        with self.assertRaisesRegex(app.ReminderError, "解密失败"):
            app.decrypt_config(self.envelope, "wrong-password")

    def test_existing_ciphertext_with_legacy_senders_still_decrypts(self):
        self.data["senders"] = ["sender-a@example.com", "sender-b@example.net"]
        envelope = app.encrypt_config(self.data, PASSWORD)
        restored = app.decrypt_config(envelope, PASSWORD)
        self.assertEqual(restored, app.parse_config(sample_data()))
        ciphertext_text = json.dumps(envelope)
        for sender in self.data["senders"]:
            self.assertNotIn(sender, ciphertext_text)

    def test_tampering_is_detected(self):
        ciphertext = bytearray(base64.b64decode(self.envelope["ciphertext"]))
        ciphertext[0] ^= 1
        self.envelope["ciphertext"] = base64.b64encode(ciphertext).decode("ascii")
        with self.assertRaisesRegex(app.ReminderError, "解密失败"):
            app.decrypt_config(self.envelope, PASSWORD)

    def test_encrypting_same_data_twice_produces_different_ciphertexts(self):
        other = app.encrypt_config(self.data, PASSWORD)
        self.assertNotEqual(self.envelope["salt"], other["salt"])
        self.assertNotEqual(self.envelope["ciphertext"], other["ciphertext"])

    def test_malformed_envelopes_fail_cleanly(self):
        for envelope in ({}, {"version": 2}, {**self.envelope, "nonce": "invalid!"},
                         {**self.envelope, "salt": None}):
            with self.subTest(envelope=envelope):
                with self.assertRaises(app.ReminderError):
                    app.decrypt_config(envelope, PASSWORD)


class DateTests(unittest.TestCase):
    def test_utc8_rolls_over_at_1600_utc_including_new_year(self):
        self.assertEqual(app.today_utc8(datetime(2026, 12, 31, 15, 59, 59, tzinfo=timezone.utc)), date(2026, 12, 31))
        self.assertEqual(app.today_utc8(datetime(2026, 12, 31, 16, tzinfo=timezone.utc)), date(2027, 1, 1))

    def test_birthdays_match_month_and_day(self):
        people = app.birthday_people(app.parse_config(sample_data()).groups[0], date(2030, 1, 1))
        self.assertEqual([p.name for p in people], ["测试同学甲", "测试同学乙"])

    def test_leap_birthday_only_matches_february_29(self):
        group = app.parse_config(sample_data()).groups[0]
        self.assertEqual(len(app.birthday_people(group, date(2028, 2, 29))), 1)
        self.assertEqual(app.birthday_people(group, date(2027, 2, 28)), ())
        self.assertEqual(app.birthday_people(group, date(2027, 3, 1)), ())

    def test_matching_groups_keep_birthday_lists_separate(self):
        config = app.parse_config({"groups": [
            {"name": "我的朋友", "birthdays": [["朋友甲", "0101"], ["朋友乙", "0202"]], "recipients": ["me@example.com"]},
            {"name": "同学", "birthdays": [["同学丙", "0101"]], "recipients": ["class@example.com"]},
        ]})
        matches = app.matching_groups(config, date(2026, 1, 1))
        self.assertEqual(len(matches), 2)
        self.assertEqual(matches[0][0].name, "我的朋友")
        self.assertEqual([person.name for person in matches[0][1]], ["朋友甲"])
        self.assertEqual(matches[1][0].name, "同学")
        self.assertEqual([person.name for person in matches[1][1]], ["同学丙"])

    def test_selection_requires_group_when_config_has_multiple_groups(self):
        config = app.parse_config({"groups": [
            {"name": "我的朋友", "birthdays": [], "recipients": ["me@example.com"]},
            {"name": "同学", "birthdays": [], "recipients": ["class@example.com"]},
        ]})
        with self.assertRaisesRegex(app.ReminderError, "--group"):
            app.select_group(config, None)
        self.assertEqual(app.select_group(config, "我的朋友").recipients, ("me@example.com",))
        with self.assertRaisesRegex(app.ReminderError, "找不到"):
            app.select_group(config, "unknown")


SMTP_ENV = {
    "SMTP_HOST": "smtp.example.com",
    "SMTP_USERNAME": "sender@example.com",
    "SMTP_PASSWORD": "smtp-app-password-for-tests",
}


class CliTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.source = Path(self.temp.name) / "data.local.json"
        self.encrypted = Path(self.temp.name) / "data.enc.json"
        self.source.write_text(json.dumps(sample_data()), encoding="utf-8")
        self.stdout, self.stderr = io.StringIO(), io.StringIO()

    def encrypt(self):
        return app.main(["encrypt", "--input", str(self.source), "--output", str(self.encrypted)])

    @patch.dict(os.environ, {"BIRTHDAY_PASSWORD": PASSWORD}, clear=True)
    @patch.object(app, "send_reminders")
    def test_encrypt_and_simulate_without_smtp_or_personal_logs(self, send):
        with redirect_stdout(self.stdout), redirect_stderr(self.stderr):
            self.assertEqual(self.encrypt(), 0)
            self.assertEqual(app.main(["run", "--data", str(self.encrypted), "--dry-run", "--date", "2026-01-01"]), 0)
        send.assert_not_called()
        output = self.stdout.getvalue() + self.stderr.getvalue()
        self.assertIn("今日生日 2 人", output)
        self.assertIn("目标收件人 2 个", output)
        self.assertNotIn("测试同学甲", output)
        self.assertNotIn("first@example.com", output)

    @patch.dict(os.environ, {"BIRTHDAY_PASSWORD": PASSWORD}, clear=True)
    @patch.object(app, "send_reminders")
    def test_unknown_and_nonmatching_birthdays_never_send(self, send):
        for birthdays in ([["未知", "NULL"]], [["已知", "0201"]]):
            with self.subTest(birthdays=birthdays):
                data = sample_data()
                data["birthdays"] = birthdays
                self.source.write_text(json.dumps(data), encoding="utf-8")
                with redirect_stdout(self.stdout), patch.object(app, "today_utc8", return_value=date(2026, 1, 1)):
                    self.assertEqual(self.encrypt(), 0)
                    self.assertEqual(app.main(["run", "--data", str(self.encrypted)]), 0)
        send.assert_not_called()

    @patch.dict(os.environ, {"BIRTHDAY_PASSWORD": PASSWORD}, clear=True)
    @patch.object(app, "send_reminders", return_value=app.DeliveryReport(2, ()))
    def test_matching_current_date_sends(self, send):
        with redirect_stdout(self.stdout), patch.object(app, "today_utc8", return_value=date(2026, 1, 1)):
            self.assertEqual(self.encrypt(), 0)
            self.assertEqual(app.main(["run", "--data", str(self.encrypted)]), 0)
        self.assertEqual(len(send.call_args.args[0][0][1]), 2)
        self.assertEqual(send.call_args.args[1], date(2026, 1, 1))

    @patch.dict(os.environ, {"BIRTHDAY_PASSWORD": PASSWORD}, clear=True)
    @patch.object(app, "send_reminders", return_value=app.DeliveryReport(1, ()))
    def test_daily_run_only_sends_groups_with_matching_birthdays(self, send):
        data = {"groups": [
            {"name": "我的朋友", "birthdays": [["朋友甲", "0101"]], "recipients": ["me@example.com"]},
            {"name": "同学", "birthdays": [["同学乙", "0202"]], "recipients": ["class@example.com"]},
        ]}
        self.source.write_text(json.dumps(data, ensure_ascii=False), encoding="utf-8")
        with redirect_stdout(self.stdout), patch.object(app, "today_utc8", return_value=date(2026, 1, 1)):
            self.assertEqual(self.encrypt(), 0)
            self.assertEqual(app.main(["run", "--data", str(self.encrypted)]), 0)
        reminders = send.call_args.args[0]
        self.assertEqual(len(reminders), 1)
        self.assertEqual(reminders[0][0].name, "我的朋友")
        self.assertEqual([person.name for person in reminders[0][1]], ["朋友甲"])
        self.assertEqual(send.call_args.args[1], date(2026, 1, 1))

    def test_override_date_requires_dry_run(self):
        with redirect_stderr(self.stderr), self.assertRaises(SystemExit) as error:
            app.main(["run", "--date", "2026-01-01"])
        self.assertEqual(error.exception.code, 2)

    @patch.dict(os.environ, {"BIRTHDAY_PASSWORD": PASSWORD}, clear=True)
    def test_input_cannot_be_overwritten_by_ciphertext(self):
        original = self.source.read_bytes()
        with redirect_stderr(self.stderr):
            self.assertEqual(app.main(["encrypt", "--input", str(self.source), "--output", str(self.source)]), 1)
        self.assertEqual(self.source.read_bytes(), original)

    @patch.dict(os.environ, SMTP_ENV, clear=True)
    @patch.object(app.smtplib, "SMTP_SSL")
    def test_aman_test_constructs_real_emails_even_when_smtp_auth_fails(self, smtp_ssl):
        client = smtp_ssl.return_value
        client.login.side_effect = smtplib.SMTPAuthenticationError(535, b"private server text")
        original = self.source.read_bytes()
        outbox = Path(self.temp.name) / "outbox"
        with redirect_stdout(self.stdout), redirect_stderr(self.stderr):
            result = app.main(["test-mail", "--name", "Aman", "--local-data", str(self.source), "--save-dir", str(outbox)])
        self.assertEqual(result, 1)
        self.assertEqual(self.source.read_bytes(), original)
        for number, recipient in enumerate(app.parse_config(sample_data()).groups[0].recipients, 1):
            message = BytesParser(policy=EMAIL_POLICY).parsebytes((outbox / f"recipient-{number}.eml").read_bytes())
            self.assertIn("【测试】", str(message["Subject"]))
            self.assertEqual(str(message["From"]), "生日提醒 <sender@example.com>")
            self.assertEqual(str(message["To"]), recipient)
            self.assertIn("Aman", message.get_content())
            self.assertIn("假设", message.get_content())
            self.assertNotIn("测试同学甲", message.get_content())
        client.send_message.assert_not_called()
        self.assertIn("535", self.stderr.getvalue())
        self.assertNotIn("private server text", self.stderr.getvalue())

    @patch.dict(os.environ, {}, clear=True)
    @patch.object(app.smtplib, "SMTP_SSL")
    @patch.object(app.smtplib, "SMTP")
    def test_aman_dry_run_requires_no_sender_or_network(self, smtp, smtp_ssl):
        with redirect_stdout(self.stdout):
            result = app.main(["test-mail", "--name", "Aman", "--local-data", str(self.source), "--dry-run"])
        self.assertEqual(result, 0)
        smtp.assert_not_called()
        smtp_ssl.assert_not_called()

    @patch.dict(os.environ, {}, clear=True)
    @patch.object(app.smtplib, "SMTP_SSL")
    @patch.object(app.smtplib, "SMTP")
    def test_aman_test_requires_explicit_group_for_multiple_audiences(self, smtp, smtp_ssl):
        self.source.write_text(json.dumps({"groups": [
            {"name": "我的朋友", "birthdays": [], "recipients": ["me@example.com"]},
            {"name": "同学", "birthdays": [], "recipients": ["class@example.com"]},
        ]}, ensure_ascii=False), encoding="utf-8")
        with redirect_stderr(self.stderr):
            result = app.main(["test-mail", "--name", "Aman", "--local-data", str(self.source), "--dry-run"])
        self.assertEqual(result, 1)
        self.assertIn("--group", self.stderr.getvalue())
        smtp.assert_not_called()
        smtp_ssl.assert_not_called()

    @patch.dict(os.environ, SMTP_ENV, clear=True)
    @patch.object(app.smtplib, "SMTP_SSL")
    def test_aman_test_only_reaches_selected_group_and_keeps_data_unchanged(self, smtp_ssl):
        client = smtp_ssl.return_value
        client.send_message.return_value = {}
        self.source.write_text(json.dumps({"groups": [
            {"name": "我的朋友", "birthdays": [["朋友甲", "0101"]], "recipients": ["me@example.com"]},
            {"name": "同学", "birthdays": [["同学乙", "0101"]], "recipients": ["class@example.com"]},
        ]}, ensure_ascii=False), encoding="utf-8")
        original = self.source.read_bytes()
        outbox = Path(self.temp.name) / "outbox"
        with redirect_stdout(self.stdout), redirect_stderr(self.stderr):
            result = app.main(["test-mail", "--name", "Aman", "--group", "我的朋友",
                               "--local-data", str(self.source), "--save-dir", str(outbox)])
        self.assertEqual(result, 0)
        self.assertEqual(self.source.read_bytes(), original)
        client.send_message.assert_called_once()
        self.assertEqual(client.send_message.call_args.kwargs["to_addrs"], ["me@example.com"])
        message = client.send_message.call_args.args[0]
        self.assertIn("Aman", message.get_content())
        self.assertIn("我的朋友", message.get_content())
        self.assertNotIn("同学乙", message.get_content())
        self.assertEqual(len(list(outbox.glob("*.eml"))), 1)

    @patch.dict(os.environ, {"BIRTHDAY_PASSWORD": PASSWORD}, clear=True)
    @patch.object(app.smtplib, "SMTP_SSL")
    def test_group_dry_run_logs_only_counts(self, smtp_ssl):
        self.source.write_text(json.dumps({"groups": [
            {"name": "私密名单名", "birthdays": [["私密朋友名", "0101"]], "recipients": ["private@example.com"]},
        ]}, ensure_ascii=False), encoding="utf-8")
        with redirect_stdout(self.stdout), redirect_stderr(self.stderr):
            self.assertEqual(self.encrypt(), 0)
            self.assertEqual(app.main(["run", "--data", str(self.encrypted), "--date", "2026-01-01", "--dry-run"]), 0)
        text = self.stdout.getvalue() + self.stderr.getvalue()
        self.assertIn("有生日的提醒组 1 个", text)
        self.assertIn("目标收件人 1 个", text)
        for value in ("私密名单名", "私密朋友名", "private@example.com"):
            self.assertNotIn(value, text)
        smtp_ssl.assert_not_called()


if __name__ == "__main__":
    unittest.main()
