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
import subprocess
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
        self.assertEqual(config.people[0].birthday, (1, 1))
        self.assertEqual(config.people[1].birthday, (1, 1))
        self.assertTrue(all(p.birthday is None for p in config.people[3:]))
        self.assertEqual(config.recipients, ("first@example.com", "second@example.com"))
        self.assertEqual(config.senders, ())

    def test_sender_pool_preserves_order_and_removes_duplicates(self):
        data = sample_data()
        data["senders"] = ["sender-a@example.com", "sender-b@example.com", "sender-a@example.com"]
        self.assertEqual(app.parse_config(data).senders, ("sender-a@example.com", "sender-b@example.com"))

    def test_invalid_sender_pool_is_rejected_without_printing_addresses(self):
        for senders in ([], None, "private@example.com", ["bad-address"], [None],
                        ["private@example.com\r\nBcc: private@example.org"]):
            with self.subTest(senders=senders):
                data = sample_data()
                data["senders"] = senders
                with self.assertRaises(app.ReminderError) as error:
                    app.parse_config(data)
                self.assertNotIn("private@example", str(error.exception))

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

    def test_wrong_password_fails(self):
        with self.assertRaisesRegex(app.ReminderError, "解密失败"):
            app.decrypt_config(self.envelope, "wrong-password")

    def test_sender_pool_is_encrypted_and_survives_round_trip(self):
        self.data["senders"] = ["sender-a@example.com", "sender-b@example.net"]
        envelope = app.encrypt_config(self.data, PASSWORD)
        restored = app.decrypt_config(envelope, PASSWORD)
        self.assertEqual(restored.senders, tuple(self.data["senders"]))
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
        people = app.birthday_people(app.parse_config(sample_data()), date(2030, 1, 1))
        self.assertEqual([p.name for p in people], ["测试同学甲", "测试同学乙"])

    def test_leap_birthday_only_matches_february_29(self):
        config = app.parse_config(sample_data())
        self.assertEqual(len(app.birthday_people(config, date(2028, 2, 29))), 1)
        self.assertEqual(app.birthday_people(config, date(2027, 2, 28)), ())
        self.assertEqual(app.birthday_people(config, date(2027, 3, 1)), ())


MAIL_ENV = {"MAIL_FROM": "sender@example.com"}


class SenderRotationTests(unittest.TestCase):
    def setUp(self):
        data = sample_data()
        data["senders"] = ["sender-a@example.com", "sender-b@example.net", "sender-c@example.org", "sender-d@example.test"]
        self.config = app.parse_config(data)

    @patch.dict(os.environ, {}, clear=True)
    def test_daily_rotation_visits_all_senders_and_wraps_at_new_year(self):
        days = [date(2026, 12, 30), date(2026, 12, 31), date(2027, 1, 1), date(2027, 1, 2), date(2027, 1, 3)]
        chosen = [app.mail_identity(self.config, day)[0] for day in days]
        self.assertEqual(set(chosen[:4]), set(self.config.senders))
        self.assertEqual(chosen[4], chosen[0])
        for previous, following in zip(chosen, chosen[1:]):
            self.assertEqual((self.config.senders.index(previous) + 1) % 4, self.config.senders.index(following))

    @patch.dict(os.environ, MAIL_ENV, clear=True)
    def test_pool_takes_priority_over_legacy_mail_from(self):
        first = app.mail_identity(self.config, date(2026, 11, 28))
        self.assertIn(first[0], self.config.senders)
        self.assertEqual(first[1], first[0].rsplit("@", 1)[1])
        self.assertEqual(app.mail_identity(self.config, date(2026, 11, 28)), first)

    @patch.dict(os.environ, {"MAIL_HELO": "mail.host.example"}, clear=True)
    def test_explicit_helo_is_preserved(self):
        self.assertEqual(app.mail_identity(self.config, date(2026, 11, 28))[1], "mail.host.example")

    @patch.dict(os.environ, {}, clear=True)
    def test_one_sender_needs_no_mail_from_and_is_stable(self):
        config = app.Config(self.config.people, self.config.recipients, ("only@example.com",))
        self.assertEqual(app.mail_identity(config, date(2026, 11, 28)), ("only@example.com", "example.com"))
        self.assertEqual(app.mail_identity(config, date(2026, 11, 29)), ("only@example.com", "example.com"))

    @patch.dict(os.environ, {}, clear=True)
    def test_no_pool_and_no_mail_from_reports_missing_sender(self):
        with self.assertRaisesRegex(app.ReminderError, "MAIL_FROM"):
            app.mail_identity(app.parse_config(sample_data()), date(2026, 11, 28))


class MxTests(unittest.TestCase):
    def answer(self, text, code=0, stderr=""):
        return subprocess.CompletedProcess([], code, text, stderr)

    @patch.object(app.subprocess, "run")
    def test_mx_priority_sorting_and_deduplication(self, run):
        run.return_value = self.answer(""";; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 1
example.com. 300 IN MX 20 backup.example.com.
example.com. 300 IN MX 10 primary.example.com.
example.com. 300 IN MX 20 backup.example.com.
""")
        self.assertEqual(app.resolve_mx("example.com"), ("primary.example.com", "backup.example.com"))
        self.assertIsInstance(run.call_args.args[0], list)

    @patch.object(app.subprocess, "run")
    def test_no_mx_uses_implicit_mx(self, run):
        run.return_value = self.answer(";; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 1\n")
        self.assertEqual(app.resolve_mx("example.com"), ("example.com",))

    @patch.object(app.subprocess, "run")
    def test_null_mx_is_not_implicit_mx(self, run):
        run.return_value = self.answer(";; status: NOERROR\nexample.com. 300 IN MX 0 .\n")
        with self.assertRaisesRegex(app.ReminderError, "Null MX"):
            app.resolve_mx("example.com")

    @patch.object(app.subprocess, "run")
    def test_dns_errors_never_fall_back_to_implicit_mx(self, run):
        for status in ("NXDOMAIN", "SERVFAIL", "REFUSED"):
            with self.subTest(status=status):
                run.return_value = self.answer(f";; status: {status}\n")
                with self.assertRaisesRegex(app.ReminderError, status):
                    app.resolve_mx("example.com")

    @patch.object(app.subprocess, "run")
    def test_network_denied_is_reported_without_private_dns_output(self, run):
        run.return_value = self.answer("", 10, "private-domain.test: Operation not permitted")
        with self.assertRaisesRegex(app.ReminderError, "禁止 DNS") as error:
            app.resolve_mx("example.com")
        self.assertNotIn("private-domain.test", str(error.exception))

    @patch.object(app.subprocess, "run", side_effect=subprocess.TimeoutExpired("dig", 5))
    def test_dns_timeout(self, run):
        with self.assertRaisesRegex(app.ReminderError, "超时"):
            app.resolve_mx("example.com")


class MailTests(unittest.TestCase):
    def setUp(self):
        self.config = app.parse_config(sample_data())
        self.today = date(2026, 1, 1)
        self.people = app.birthday_people(self.config, self.today)

    def smtp_client(self, smtp):
        client = smtp.return_value
        client.has_extn.return_value = False
        client.send_message.return_value = {}
        return client

    @patch.dict(os.environ, MAIL_ENV, clear=True)
    @patch.object(app, "resolve_mx", return_value=("mx.example.com",))
    @patch.object(app.smtplib, "SMTP")
    def test_direct_port_25_without_login_and_private_recipient_messages(self, smtp, resolve):
        client = self.smtp_client(smtp)
        report = app.send_reminders(self.config, self.people, self.today)
        self.assertEqual(report, app.DeliveryReport(2, ()))
        self.assertEqual(smtp.call_args.args, ("mx.example.com", 25))
        self.assertEqual(smtp.call_args.kwargs["local_hostname"], "example.com")
        client.login.assert_not_called()
        resolve.assert_called_once_with("example.com")
        self.assertEqual(client.send_message.call_count, 2)
        for call, recipient in zip(client.send_message.call_args_list, self.config.recipients):
            message = call.args[0]
            self.assertEqual(str(message["To"]), recipient)
            self.assertIsNone(message["Cc"])
            self.assertIsNone(message["Bcc"])
            self.assertEqual(call.kwargs["to_addrs"], [recipient])
            self.assertEqual(call.kwargs["from_addr"], "sender@example.com")
            self.assertIn("测试同学甲", message.get_content())
            self.assertIn("测试同学乙", message.get_content())
            self.assertIn("2026-01-01", message.get_content())
            # Quoted-printable keeps the wire message valid without 8BITMIME.
            message.as_bytes().decode("ascii")

    @patch.dict(os.environ, {}, clear=True)
    @patch.object(app, "resolve_mx", return_value=("mx.example.com",))
    @patch.object(app.smtplib, "SMTP")
    def test_pool_rotation_changes_headers_and_envelope_together(self, smtp, resolve):
        client = self.smtp_client(smtp)
        data = sample_data()
        data["senders"] = ["sender-a@example.com", "sender-b@example.net"]
        config = app.parse_config(data)
        chosen = []
        for today in (date(2026, 12, 31), date(2027, 1, 1)):
            client.send_message.reset_mock()
            expected, helo = app.mail_identity(config, today)
            report = app.send_reminders(config, self.people, today)
            self.assertEqual(report.accepted, 2)
            self.assertEqual(smtp.call_args.kwargs["local_hostname"], helo)
            for call in client.send_message.call_args_list:
                message = call.args[0]
                self.assertEqual(message["From"].addresses[0].addr_spec, expected)
                self.assertEqual(call.kwargs["from_addr"], expected)
                self.assertTrue(str(message["Message-ID"]).endswith("@" + helo + ">"))
            chosen.append(expected)
        self.assertNotEqual(chosen[0], chosen[1])

    @patch.dict(os.environ, {}, clear=True)
    @patch.object(app, "resolve_mx", return_value=("primary.example.com", "backup.example.com"))
    @patch.object(app.smtplib, "SMTP")
    def test_sender_pool_does_not_retry_permanent_refusal_with_another_sender(self, smtp, resolve):
        client = self.smtp_client(smtp)
        client.send_message.side_effect = smtplib.SMTPDataError(550, b"rejected")
        data = sample_data()
        data["senders"] = ["sender-a@example.com", "sender-b@example.net"]
        config = app.parse_config(data)
        report = app.send_reminders(config, self.people, self.today)
        self.assertEqual(report.accepted, 0)
        self.assertEqual(len(report.issues), 2)
        self.assertEqual(smtp.call_count, 2)
        expected = app.mail_identity(config, self.today)[0]
        self.assertTrue(all(call.kwargs["from_addr"] == expected for call in client.send_message.call_args_list))

    @patch.dict(os.environ, MAIL_ENV, clear=True)
    @patch.object(app, "resolve_mx", return_value=("mx.example.com",))
    @patch.object(app.smtplib, "SMTP")
    def test_starttls_happens_before_mail_transfer(self, smtp, resolve):
        client = self.smtp_client(smtp)
        client.has_extn.return_value = True
        app.send_reminders(self.config, self.people, self.today)
        methods = [call[0] for call in client.method_calls]
        self.assertLess(methods.index("starttls"), methods.index("send_message"))
        client.login.assert_not_called()

    @patch.dict(os.environ, MAIL_ENV, clear=True)
    @patch.object(app, "resolve_mx", return_value=("primary.example.com", "backup.example.com"))
    @patch.object(app.smtplib, "SMTP")
    def test_permanent_refusal_does_not_retry_or_skip_other_recipients(self, smtp, resolve):
        client = self.smtp_client(smtp)
        client.send_message.side_effect = [smtplib.SMTPRecipientsRefused({"first@example.com": (550, b"refused")}), None]
        report = app.send_reminders(self.config, self.people, self.today)
        self.assertEqual(report.accepted, 1)
        self.assertEqual(len(report.issues), 1)
        self.assertIn("550", report.issues[0].reason)
        self.assertEqual(client.send_message.call_count, 2)
        self.assertEqual(smtp.call_count, 2)
        self.assertNotIn("first@example.com", report.issues[0].reason)

    @patch.dict(os.environ, MAIL_ENV, clear=True)
    @patch.object(app, "resolve_mx", return_value=("primary.example.com", "backup.example.com"))
    @patch.object(app.smtplib, "SMTP")
    def test_connection_failure_tries_backup_mx(self, smtp, resolve):
        client = self.smtp_client(smtp)
        smtp.side_effect = [TimeoutError(), client, client]
        report = app.send_reminders(self.config, self.people, self.today)
        self.assertEqual(report.accepted, 2)
        self.assertEqual(smtp.call_args_list[1].args[0], "backup.example.com")

    @patch.dict(os.environ, MAIL_ENV, clear=True)
    @patch.object(app, "resolve_mx", return_value=("primary.example.com", "backup.example.com"))
    @patch.object(app.smtplib, "SMTP")
    def test_disconnect_during_data_is_uncertain_and_does_not_retry(self, smtp, resolve):
        client = self.smtp_client(smtp)
        client.send_message.side_effect = smtplib.SMTPServerDisconnected("private@example.com")
        report = app.send_reminders(self.config, self.people, self.today)
        self.assertEqual(report.accepted, 0)
        self.assertEqual(smtp.call_count, 2)
        for issue in report.issues:
            self.assertIn("结果未知", issue.reason)
            self.assertNotIn("private@example.com", issue.reason)

    @patch.dict(os.environ, MAIL_ENV, clear=True)
    @patch.object(app, "resolve_mx", return_value=("mx.example.com",))
    @patch.object(app.smtplib, "SMTP")
    def test_quit_failure_after_acceptance_does_not_trigger_resend(self, smtp, resolve):
        client = self.smtp_client(smtp)
        client.quit.side_effect = smtplib.SMTPServerDisconnected()
        report = app.send_reminders(self.config, self.people, self.today)
        self.assertEqual(report.accepted, 2)
        self.assertEqual(client.send_message.call_count, 2)

    @patch.dict(os.environ, MAIL_ENV, clear=True)
    @patch.object(app, "resolve_mx", side_effect=app.ReminderError("DNS 查询失败"))
    @patch.object(app.smtplib, "SMTP")
    def test_dns_failure_does_not_attempt_smtp_or_report_acceptance(self, smtp, resolve):
        report = app.send_reminders(self.config, self.people, self.today)
        self.assertEqual(report.accepted, 0)
        self.assertEqual(len(report.issues), 2)
        resolve.assert_called_once()
        smtp.assert_not_called()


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
        self.assertIn("收件人 2 个", output)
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
        self.assertEqual(len(send.call_args.args[1]), 2)
        self.assertEqual(send.call_args.args[2], date(2026, 1, 1))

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

    @patch.dict(os.environ, MAIL_ENV, clear=True)
    @patch.object(app, "resolve_mx", side_effect=app.ReminderError("DNS 查询失败"))
    @patch.object(app.smtplib, "SMTP")
    def test_aman_test_constructs_real_emails_even_when_dns_is_blocked(self, smtp, resolve):
        original = self.source.read_bytes()
        outbox = Path(self.temp.name) / "outbox"
        with redirect_stdout(self.stdout), redirect_stderr(self.stderr):
            result = app.main(["test-mail", "--name", "Aman", "--local-data", str(self.source), "--save-dir", str(outbox)])
        self.assertEqual(result, 1)
        self.assertEqual(self.source.read_bytes(), original)
        for number, recipient in enumerate(app.parse_config(sample_data()).recipients, 1):
            message = BytesParser(policy=EMAIL_POLICY).parsebytes((outbox / f"recipient-{number}.eml").read_bytes())
            self.assertIn("【测试】", str(message["Subject"]))
            self.assertEqual(str(message["From"]), "生日提醒 <sender@example.com>")
            self.assertEqual(str(message["To"]), recipient)
            self.assertIn("Aman", message.get_content())
            self.assertIn("假设", message.get_content())
            self.assertNotIn("测试同学甲", message.get_content())
        smtp.assert_not_called()

    @patch.dict(os.environ, {}, clear=True)
    @patch.object(app, "resolve_mx")
    @patch.object(app.smtplib, "SMTP")
    def test_aman_dry_run_requires_no_sender_or_network(self, smtp, resolve):
        with redirect_stdout(self.stdout):
            result = app.main(["test-mail", "--name", "Aman", "--local-data", str(self.source), "--dry-run"])
        self.assertEqual(result, 0)
        smtp.assert_not_called()
        resolve.assert_not_called()


if __name__ == "__main__":
    unittest.main()
