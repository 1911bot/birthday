from datetime import date
import os
import smtplib
import ssl
import unittest
from unittest.mock import patch

import birthday_reminder as app


SMTP_ENV = {
    "SMTP_HOST": "smtp.example.com",
    "SMTP_USERNAME": "sender@example.com",
    "SMTP_PASSWORD": "smtp-app-password-for-tests",
}


@patch.dict(os.environ, SMTP_ENV, clear=True)
class AuthenticatedDeliveryTests(unittest.TestCase):
    def setUp(self):
        # 已有密文可能仍含临时发件人列表；它不能覆盖真实 SMTP 发件人。
        self.config = app.parse_config({
            "birthdays": [["测试同学", "0101"]],
            "recipients": ["first@example.net", "second@example.org"],
            "senders": ["legacy@temporary.example"],
        })
        self.group = self.config.groups[0]
        self.today = date(2026, 1, 1)
        self.people = app.birthday_people(self.group, self.today)

    def client(self, factory):
        client = factory.return_value
        client.send_message.return_value = {}
        return client

    @patch.object(app.smtplib, "SMTP")
    @patch.object(app.smtplib, "SMTP_SSL")
    def test_ssl_logs_in_before_sending_separate_messages_on_port_465(self, smtp_ssl, smtp):
        client = self.client(smtp_ssl)
        report = app.send_reminders(((self.group, self.people),), self.today)
        self.assertEqual(report, app.DeliveryReport(2, ()))
        self.assertEqual(smtp_ssl.call_args.args, ("smtp.example.com", 465))
        self.assertEqual(smtp_ssl.call_args.kwargs["context"].verify_mode, ssl.CERT_REQUIRED)
        smtp.assert_not_called()
        client.login.assert_called_once_with("sender@example.com", SMTP_ENV["SMTP_PASSWORD"])
        methods = [call[0] for call in client.method_calls]
        self.assertLess(methods.index("login"), methods.index("send_message"))
        for call, recipient in zip(client.send_message.call_args_list, self.group.recipients):
            message = call.args[0]
            self.assertEqual(message["From"].addresses[0].addr_spec, "sender@example.com")
            self.assertEqual(str(message["To"]), recipient)
            self.assertEqual(call.kwargs, {"from_addr": "sender@example.com", "to_addrs": [recipient]})
            self.assertIsNone(message["Cc"])
            self.assertIsNone(message["Bcc"])
            self.assertIn("测试同学", message.get_content())

    @patch.object(app.smtplib, "SMTP_SSL")
    def test_personal_birthdays_only_reach_their_group_recipients(self, smtp_ssl):
        client = self.client(smtp_ssl)
        config = app.parse_config({"groups": [
            {"name": "同学名单", "birthdays": [["共同同学", "0101"]],
             "recipients": ["me@example.com", "class@example.com"]},
            {"name": "我的朋友", "birthdays": [["私人朋友", "0101"]],
             "recipients": ["me@example.com"]},
        ]})
        report = app.send_reminders(app.matching_groups(config, self.today), self.today)
        self.assertEqual(report, app.DeliveryReport(3, ()))
        client.login.assert_called_once()
        sent = client.send_message.call_args_list
        self.assertEqual(len(sent), 3)
        for call in sent:
            message = call.args[0]
            body = message.get_content()
            if "私人朋友" in body:
                self.assertEqual(str(message["To"]), "me@example.com")
                self.assertEqual(call.kwargs["to_addrs"], ["me@example.com"])
                self.assertIn("我的朋友", body)
                self.assertNotIn("共同同学", body)
                self.assertNotIn("同学名单", body)
            else:
                self.assertIn("共同同学", body)
                self.assertNotIn("私人朋友", body)
                self.assertNotIn("我的朋友", body)
            self.assertIsNone(message["Cc"])
            self.assertIsNone(message["Bcc"])
        bodies_to_class = [call.args[0].get_content() for call in sent
                           if call.kwargs["to_addrs"] == ["class@example.com"]]
        self.assertEqual(len(bodies_to_class), 1)
        self.assertNotIn("私人朋友", bodies_to_class[0])

    @patch.object(app.smtplib, "SMTP_SSL")
    def test_silent_groups_do_not_receive_other_groups_birthdays(self, smtp_ssl):
        client = self.client(smtp_ssl)
        config = app.parse_config({"groups": [
            {"name": "同学名单", "birthdays": [["共同同学", "0202"]], "recipients": ["class@example.com"]},
            {"name": "我的朋友", "birthdays": [["私人朋友", "0101"]], "recipients": ["me@example.com"]},
        ]})
        report = app.send_reminders(app.matching_groups(config, self.today), self.today)
        self.assertEqual(report, app.DeliveryReport(1, ()))
        client.send_message.assert_called_once()
        self.assertEqual(client.send_message.call_args.kwargs["to_addrs"], ["me@example.com"])
        self.assertNotIn("共同同学", client.send_message.call_args.args[0].get_content())

    @patch.dict(os.environ, {}, clear=True)
    @patch.object(app.smtplib, "SMTP_SSL")
    @patch.object(app.smtplib, "SMTP")
    def test_empty_reminder_list_does_not_require_smtp_settings(self, smtp, smtp_ssl):
        self.assertEqual(app.send_reminders((), self.today), app.DeliveryReport(0, ()))
        smtp.assert_not_called()
        smtp_ssl.assert_not_called()

    @patch.dict(os.environ, {"SMTP_SECURITY": "starttls"})
    @patch.object(app.smtplib, "SMTP_SSL")
    @patch.object(app.smtplib, "SMTP")
    def test_starttls_port_587_encrypts_before_login(self, smtp, smtp_ssl):
        client = self.client(smtp)
        report = app.send_reminders(((self.group, self.people),), self.today)
        self.assertEqual(report.accepted, 2)
        self.assertEqual(smtp.call_args.args, ("smtp.example.com", 587))
        smtp_ssl.assert_not_called()
        methods = [call[0] for call in client.method_calls]
        self.assertLess(methods.index("starttls"), methods.index("login"))
        self.assertLess(methods.index("login"), methods.index("send_message"))
        self.assertEqual(client.starttls.call_args.kwargs["context"].verify_mode, ssl.CERT_REQUIRED)

    @patch.object(app.smtplib, "SMTP_SSL")
    def test_auth_failure_does_not_send_or_expose_credentials(self, smtp_ssl):
        client = self.client(smtp_ssl)
        client.login.side_effect = smtplib.SMTPAuthenticationError(535, b"sender@example.com smtp-app-password-for-tests")
        with self.assertRaisesRegex(app.ReminderError, "SMTP.*535") as error:
            app.send_reminders(((self.group, self.people),), self.today)
        client.send_message.assert_not_called()
        self.assertNotIn(SMTP_ENV["SMTP_PASSWORD"], str(error.exception))
        self.assertNotIn(SMTP_ENV["SMTP_USERNAME"], str(error.exception))

    @patch.object(app.smtplib, "SMTP_SSL")
    def test_rejected_recipient_does_not_skip_others(self, smtp_ssl):
        client = self.client(smtp_ssl)
        client.send_message.side_effect = [
            smtplib.SMTPRecipientsRefused({"first@example.net": (550, b"private server text")}), {},
        ]
        report = app.send_reminders(((self.group, self.people),), self.today)
        self.assertEqual(report.accepted, 1)
        self.assertEqual(len(report.issues), 1)
        self.assertEqual(report.issues[0].recipient_number, 1)
        self.assertIn("550", report.issues[0].reason)
        self.assertNotIn("first@example.net", report.issues[0].reason)
        self.assertEqual(client.send_message.call_count, 2)

    @patch.object(app.smtplib, "SMTP_SSL")
    def test_data_refusal_continues_to_next_recipient(self, smtp_ssl):
        client = self.client(smtp_ssl)
        client.send_message.side_effect = [smtplib.SMTPDataError(554, b"private server text"), {}]
        report = app.send_reminders(((self.group, self.people),), self.today)
        self.assertEqual(report.accepted, 1)
        self.assertEqual(len(report.issues), 1)
        self.assertIn("554", report.issues[0].reason)
        self.assertNotIn("private server text", report.issues[0].reason)

    @patch.object(app.smtplib, "SMTP_SSL")
    def test_service_shutdown_marks_later_recipients_unattempted(self, smtp_ssl):
        client = self.client(smtp_ssl)
        client.send_message.side_effect = smtplib.SMTPDataError(421, b"closing")
        report = app.send_reminders(((self.group, self.people),), self.today)
        self.assertEqual(report.accepted, 0)
        self.assertEqual(len(report.issues), 2)
        self.assertIn("421", report.issues[0].reason)
        self.assertIn("未尝试", report.issues[1].reason)
        self.assertEqual(client.send_message.call_count, 1)

    @patch.object(app.smtplib, "SMTP_SSL")
    def test_disconnect_during_data_stops_without_retry_and_preserves_accepted_count(self, smtp_ssl):
        client = self.client(smtp_ssl)
        group = app.ReminderGroup(self.group.name, self.group.people, self.group.recipients + ("third@example.net",))
        client.send_message.side_effect = [{}, smtplib.SMTPServerDisconnected("private server text")]
        report = app.send_reminders(((group, self.people),), self.today)
        self.assertEqual(report.accepted, 1)
        self.assertEqual(len(report.issues), 2)
        self.assertIn("结果未知", report.issues[0].reason)
        self.assertIn("未尝试", report.issues[1].reason)
        self.assertEqual(client.send_message.call_count, 2)
        self.assertEqual(smtp_ssl.call_count, 1)

    @patch.object(app.smtplib, "SMTP_SSL")
    def test_quit_failure_does_not_turn_accepted_messages_into_failures(self, smtp_ssl):
        client = self.client(smtp_ssl)
        client.quit.side_effect = smtplib.SMTPServerDisconnected()
        self.assertEqual(app.send_reminders(((self.group, self.people),), self.today).accepted, 2)
        self.assertEqual(client.send_message.call_count, 2)

    @patch.dict(os.environ, {"SMTP_SECURITY": "plain"})
    @patch.object(app.smtplib, "SMTP_SSL")
    @patch.object(app.smtplib, "SMTP")
    def test_plain_smtp_is_rejected_before_connecting(self, smtp, smtp_ssl):
        with self.assertRaisesRegex(app.ReminderError, "SMTP_SECURITY"):
            app.send_reminders(((self.group, self.people),), self.today)
        smtp.assert_not_called()
        smtp_ssl.assert_not_called()

    @patch.dict(os.environ, {"SMTP_SECURITY": "starttls"})
    @patch.object(app.smtplib, "SMTP")
    def test_starttls_unsupported_never_logs_in_or_sends(self, smtp):
        client = self.client(smtp)
        client.starttls.side_effect = smtplib.SMTPNotSupportedError("no starttls")
        with self.assertRaisesRegex(app.ReminderError, "TLS"):
            app.send_reminders(((self.group, self.people),), self.today)
        client.login.assert_not_called()
        client.send_message.assert_not_called()

    @patch.dict(os.environ, {}, clear=True)
    @patch.object(app.smtplib, "SMTP_SSL")
    def test_missing_settings_fail_before_network_access(self, smtp_ssl):
        for missing in SMTP_ENV:
            env = {key: value for key, value in SMTP_ENV.items() if key != missing}
            with self.subTest(missing=missing), patch.dict(os.environ, env, clear=True):
                with self.assertRaisesRegex(app.ReminderError, missing):
                    app.send_reminders(((self.group, self.people),), self.today)
        smtp_ssl.assert_not_called()

    @patch.object(app.smtplib, "SMTP_SSL")
    @patch.object(app.smtplib, "SMTP")
    def test_invalid_port_is_rejected_before_connecting(self, smtp, smtp_ssl):
        for port in ("0", "65536", "bad"):
            with self.subTest(port=port), patch.dict(os.environ, {"SMTP_PORT": port}):
                with self.assertRaisesRegex(app.ReminderError, "SMTP_PORT"):
                    app.send_reminders(((self.group, self.people),), self.today)
        smtp.assert_not_called()
        smtp_ssl.assert_not_called()

    @patch.dict(os.environ, {"SMTP_FROM": "allowed-alias@example.com", "SMTP_PORT": "2465"})
    @patch.object(app.smtplib, "SMTP_SSL")
    def test_authorized_alias_and_custom_port(self, smtp_ssl):
        client = self.client(smtp_ssl)
        app.send_reminders(((self.group, self.people),), self.today)
        self.assertEqual(smtp_ssl.call_args.args, ("smtp.example.com", 2465))
        client.login.assert_called_once_with("sender@example.com", SMTP_ENV["SMTP_PASSWORD"])
        for call in client.send_message.call_args_list:
            self.assertEqual(call.args[0]["From"].addresses[0].addr_spec, "allowed-alias@example.com")
            self.assertEqual(call.kwargs["from_addr"], "allowed-alias@example.com")

    @patch.object(app.smtplib, "SMTP_SSL")
    def test_tls_certificate_failure_does_not_send_credentials(self, smtp_ssl):
        smtp_ssl.side_effect = ssl.SSLCertVerificationError("private server details")
        with self.assertRaisesRegex(app.ReminderError, "TLS") as error:
            app.send_reminders(((self.group, self.people),), self.today)
        self.assertNotIn("private server details", str(error.exception))


if __name__ == "__main__":
    unittest.main()
