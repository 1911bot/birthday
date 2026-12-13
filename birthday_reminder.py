"""加密生日和收件人配置，按 UTC+8 发送生日提醒。"""

from __future__ import annotations

import argparse
import base64
import binascii
from dataclasses import dataclass
from datetime import date, datetime, timedelta, timezone
from email.errors import HeaderParseError
from email.headerregistry import Address
from email.message import EmailMessage
from email.policy import SMTP as SMTP_POLICY
from email.utils import format_datetime, make_msgid
import getpass
import json
import os
from pathlib import Path
import re
import smtplib
import ssl
import sys

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt


UTC8 = timezone(timedelta(hours=8))
AAD = b"birthday-reminder:v1"


class ReminderError(Exception):
    """可向用户显示的错误；信息中不包含解密后的个人数据。"""


@dataclass(frozen=True)
class Person:
    name: str
    birthday: tuple[int, int] | None


@dataclass(frozen=True)
class ReminderGroup:
    name: str
    people: tuple[Person, ...]
    recipients: tuple[str, ...]


@dataclass(frozen=True)
class Config:
    groups: tuple[ReminderGroup, ...]


@dataclass(frozen=True)
class DeliveryIssue:
    recipient_number: int
    reason: str


@dataclass(frozen=True)
class DeliveryReport:
    accepted: int
    issues: tuple[DeliveryIssue, ...]


@dataclass(frozen=True, repr=False)
class SMTPSettings:
    host: str
    port: int
    username: str
    password: str
    sender: str
    security: str


def valid_email(value: object) -> bool:
    if not isinstance(value, str) or not value.isascii():
        return False
    if not re.fullmatch(r"[^\s@<>]+@[^\s@<>]+\.[^\s@<>]+", value):
        return False
    try:
        Address(addr_spec=value)
    except (ValueError, HeaderParseError):
        return False
    return True


def parse_birthday(value: object, position: int) -> tuple[int, int] | None:
    if value is None:
        return None
    if not isinstance(value, str):
        raise ReminderError(f"birthdays 第 {position} 条的生日必须是字符串或 null。")
    value = value.strip()
    if value.upper() in ("", "NULL"):
        return None
    if not re.fullmatch(r"(?:[0-9]{4}|[0-9]{2}-[0-9]{2})", value):
        raise ReminderError(f"birthdays 第 {position} 条的生日须为 MMDD 或 MM-DD。")
    digits = value.replace("-", "")
    month, day = int(digits[:2]), int(digits[2:])
    try:
        date(2000, month, day)  # 用闰年验证，允许 02-29。
    except ValueError:
        raise ReminderError(f"birthdays 第 {position} 条的生日日期无效。") from None
    return month, day


def parse_people(rows: object, label: str = "birthdays") -> tuple[Person, ...]:
    if not isinstance(rows, list):
        raise ReminderError(f"{label} 必须是数组。")
    people = []
    for position, row in enumerate(rows, 1):
        if not isinstance(row, list) or len(row) != 2:
            raise ReminderError(f"{label} 第 {position} 条须为 [姓名, 生日]。")
        name, birthday = row
        if not isinstance(name, str) or not name.strip() or any(c in name for c in "\r\n"):
            raise ReminderError(f"{label} 第 {position} 条的姓名无效。")
        people.append(Person(name.strip(), parse_birthday(birthday, position)))

    return tuple(people)


def parse_recipients(recipients: object, label: str = "recipients") -> tuple[str, ...]:
    if not isinstance(recipients, list) or not recipients:
        raise ReminderError(f"{label} 必须是至少包含一个邮箱的数组。")
    for position, recipient in enumerate(recipients, 1):
        if not valid_email(recipient):
            raise ReminderError(f"{label} 第 {position} 个邮箱无效，请使用普通邮箱地址。")
    return tuple(dict.fromkeys(recipients))


def parse_config(data: object) -> Config:
    if not isinstance(data, dict):
        raise ReminderError("配置顶层必须是 JSON 对象。")
    if "groups" in data:
        if "birthdays" in data or "recipients" in data:
            raise ReminderError("groups 配置不能同时包含顶层 birthdays 或 recipients。")
        rows = data["groups"]
        if not isinstance(rows, list) or not rows:
            raise ReminderError("groups 必须是至少包含一个提醒组的数组。")
        groups = []
        seen_names = set()
        for position, row in enumerate(rows, 1):
            if not isinstance(row, dict):
                raise ReminderError(f"groups 第 {position} 项必须是 JSON 对象。")
            name = row.get("name")
            if not isinstance(name, str) or not name.strip() or any(c in name for c in "\r\n"):
                raise ReminderError(f"groups 第 {position} 项的名称无效。")
            name = name.strip()
            normalized_name = name.casefold()
            if normalized_name in seen_names:
                raise ReminderError("提醒组名称不能重复。")
            seen_names.add(normalized_name)
            groups.append(ReminderGroup(
                name=name,
                people=parse_people(row.get("birthdays"), f"groups 第 {position} 项 birthdays"),
                recipients=parse_recipients(row.get("recipients"), f"groups 第 {position} 项 recipients"),
            ))
        return Config(tuple(groups))

    if "birthdays" not in data:
        raise ReminderError("配置必须包含 groups 数组或旧格式 birthdays 数组。")
    # 兼容旧密文中的 senders 字段；发件身份统一从 SMTP 配置读取。
    return Config((ReminderGroup(
        name="默认",
        people=parse_people(data["birthdays"]),
        recipients=parse_recipients(data.get("recipients")),
    ),))


def derive_key(password: str, salt: bytes) -> bytes:
    return Scrypt(salt=salt, length=32, n=2**15, r=8, p=1).derive(password.encode("utf-8"))


def encrypt_config(data: object, password: str) -> dict:
    parse_config(data)
    salt, nonce = os.urandom(16), os.urandom(12)
    plaintext = json.dumps(data, ensure_ascii=False).encode("utf-8")
    ciphertext = AESGCM(derive_key(password, salt)).encrypt(nonce, plaintext, AAD)
    return {
        "version": 1,
        "salt": base64.b64encode(salt).decode("ascii"),
        "nonce": base64.b64encode(nonce).decode("ascii"),
        "ciphertext": base64.b64encode(ciphertext).decode("ascii"),
    }


def decrypt_config(envelope: object, password: str) -> Config:
    try:
        if not isinstance(envelope, dict) or envelope.get("version") != 1:
            raise ValueError
        salt, nonce, ciphertext = (
            base64.b64decode(envelope[key], validate=True)
            for key in ("salt", "nonce", "ciphertext")
        )
        if len(salt) != 16 or len(nonce) != 12 or len(ciphertext) < 16:
            raise ValueError
    except (KeyError, ValueError, TypeError, binascii.Error):
        raise ReminderError("加密文件格式无效或版本不受支持。") from None
    try:
        plaintext = AESGCM(derive_key(password, salt)).decrypt(nonce, ciphertext, AAD)
    except InvalidTag:
        raise ReminderError("解密失败：请检查 BIRTHDAY_PASSWORD，或确认加密文件未损坏。") from None
    try:
        data = json.loads(plaintext)
    except (ValueError, UnicodeError):
        raise ReminderError("解密后的配置不是有效的 UTF-8 JSON。") from None
    return parse_config(data)


def today_utc8(now: datetime | None = None) -> date:
    if now is not None and now.tzinfo is None:
        raise ValueError("now 必须带时区。")
    return (now or datetime.now(timezone.utc)).astimezone(UTC8).date()


def birthday_people(group: ReminderGroup, today: date) -> tuple[Person, ...]:
    return tuple(person for person in group.people if person.birthday == (today.month, today.day))


def matching_groups(config: Config, today: date) -> tuple[tuple[ReminderGroup, tuple[Person, ...]], ...]:
    return tuple((group, people) for group in config.groups
                 if (people := birthday_people(group, today)))


def select_group(config: Config, name: str | None) -> ReminderGroup:
    if name is None:
        if len(config.groups) > 1:
            raise ReminderError("配置包含多个提醒组；请用 --group 指定测试目标。")
        return config.groups[0]
    for group in config.groups:
        if group.name == name:
            return group
    raise ReminderError("找不到指定的提醒组。请检查 --group 名称。")


def required_env(name: str) -> str:
    value = os.environ.get(name)
    if not value:
        raise ReminderError(f"请设置环境变量 {name}。")
    return value


def make_message(group_name: str, people: tuple[Person, ...], today: date, sender: str, recipient: str,
                 *, test: bool = False) -> EmailMessage:
    message = EmailMessage(policy=SMTP_POLICY)
    message["Subject"] = f"{'【测试】' if test else ''}生日提醒：{today:%m月%d日}（UTC+8）"
    message["From"] = Address(display_name="生日提醒", addr_spec=sender)
    message["To"] = recipient
    message["Date"] = format_datetime(datetime.now(UTC8))
    message["Message-ID"] = make_msgid(domain=sender.rsplit("@", 1)[1])
    names = "\n".join(f"- {person.name}" for person in people)
    note = "【测试邮件】本邮件假设以下人员今天过生日，用于验证邮件投递；不会修改实际生日数据。\n\n" if test else ""
    message.set_content(f"{note}提醒名单：{group_name}\n今天是北京时间 {today:%Y-%m-%d}（UTC+8）。\n\n今天过生日的有：\n{names}\n\n记得送上生日祝福！\n",
                        cte="quoted-printable")
    return message


def smtp_settings() -> SMTPSettings:
    host = required_env("SMTP_HOST").strip()
    username = required_env("SMTP_USERNAME")
    password = required_env("SMTP_PASSWORD")
    sender = os.environ.get("SMTP_FROM") or username
    if not host or any(c.isspace() for c in host) or "://" in host:
        raise ReminderError("SMTP_HOST 必须是服务器主机名，不含协议或空格。")
    if not valid_email(sender):
        raise ReminderError("SMTP_FROM 或 SMTP_USERNAME 必须提供有效的发件邮箱。")
    security = os.environ.get("SMTP_SECURITY") or "ssl"
    if security not in ("ssl", "starttls"):
        raise ReminderError("SMTP_SECURITY 只能是 ssl 或 starttls。")
    try:
        port = int(os.environ.get("SMTP_PORT") or ("465" if security == "ssl" else "587"))
        if not 1 <= port <= 65535:
            raise ValueError
    except ValueError:
        raise ReminderError("SMTP_PORT 必须是 1 到 65535 之间的整数。") from None
    return SMTPSettings(host, port, username, password, sender, security)


def connect_smtp(settings: SMTPSettings) -> smtplib.SMTP:
    client = None
    try:
        context = ssl.create_default_context()
        if settings.security == "ssl":
            client = smtplib.SMTP_SSL(settings.host, settings.port, timeout=30, context=context)
        else:
            client = smtplib.SMTP(settings.host, settings.port, timeout=30)
            client.ehlo_or_helo_if_needed()
            client.starttls(context=context)
            client.ehlo()
        client.login(settings.username, settings.password)
        return client
    except (smtplib.SMTPException, OSError) as error:
        if client is not None:
            client.close()
        if isinstance(error, smtplib.SMTPAuthenticationError):
            reason = f"SMTP 登录失败（SMTP {error.smtp_code}），请检查账号、SMTP 授权码或应用专用密码。"
        elif isinstance(error, ssl.SSLCertVerificationError):
            reason = "SMTP TLS 证书验证失败，请检查服务器主机名和端口。"
        elif isinstance(error, smtplib.SMTPNotSupportedError):
            reason = "SMTP 服务器不支持所需的 TLS 或账号认证方式，请检查安全模式。"
        else:
            reason = f"无法连接 SMTP 或完成 TLS/登录（{type(error).__name__}），请检查服务商和网络配置。"
        # 不输出 SMTP 原始响应，其中可能含邮箱地址或认证信息。
        raise ReminderError(reason) from None


def send_reminders(reminders: tuple[tuple[ReminderGroup, tuple[Person, ...]], ...], today: date,
                   *, test: bool = False, save_dir: Path | None = None) -> DeliveryReport:
    deliveries = tuple((group, people, recipient)
                       for group, people in reminders
                       for recipient in group.recipients)
    if not deliveries:
        return DeliveryReport(0, ())
    settings = smtp_settings()
    sender = settings.sender
    messages = [make_message(group.name, people, today, sender, recipient, test=test)
                for group, people, recipient in deliveries]
    if save_dir is not None:
        try:
            save_dir.mkdir(parents=True, exist_ok=True)
            for number, message in enumerate(messages, 1):
                (save_dir / f"recipient-{number}.eml").write_bytes(message.as_bytes())
        except OSError:
            raise ReminderError("无法保存待投递的 .eml 邮件文件。") from None
    accepted, issues = 0, []
    client = connect_smtp(settings)
    try:
        for number, ((_, _, recipient), message) in enumerate(zip(deliveries, messages), 1):
            try:
                refused = client.send_message(message, from_addr=sender, to_addrs=[recipient])
                if refused:
                    raise smtplib.SMTPRecipientsRefused(refused)
                accepted += 1
            except smtplib.SMTPRecipientsRefused as error:
                codes = [value[0] for value in error.recipients.values()]
                code = codes[0] if codes else 550
                issues.append(DeliveryIssue(number, f"SMTP 服务拒绝收件地址（SMTP {code}）。"))
            except smtplib.SMTPDataError as error:
                issues.append(DeliveryIssue(number, f"SMTP 服务拒绝邮件内容（SMTP {error.smtp_code}）。"))
                if error.smtp_code == 421:
                    issues.extend(DeliveryIssue(n, "SMTP 服务已关闭连接，未尝试投递。")
                                  for n in range(number + 1, len(messages) + 1))
                    break
            except (smtplib.SMTPException, OSError):
                issues.append(DeliveryIssue(number, "SMTP 邮件传输失败，结果未知；为避免重复，没有自动重发。"))
                issues.extend(DeliveryIssue(n, "SMTP 连接不可用，未尝试投递。")
                              for n in range(number + 1, len(messages) + 1))
                break
    finally:
        try:
            client.quit()
        except (smtplib.SMTPException, OSError):
            client.close()  # DATA 已被接受时，QUIT 失败不能触发重发。
    return DeliveryReport(accepted, tuple(issues))


def print_delivery_report(report: DeliveryReport) -> int:
    print(f"SMTP 服务已接受 {report.accepted} 封；未确认被接受 {len(report.issues)} 封。")
    for issue in report.issues:
        print(f"收件人 #{issue.recipient_number}：{issue.reason}", file=sys.stderr)
    return 1 if report.issues else 0


def read_json(path: Path) -> object:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError, UnicodeError):
        raise ReminderError("无法读取配置文件，请检查路径和 JSON 格式。") from None


def get_password(confirm: bool = False) -> str:
    password = os.environ.get("BIRTHDAY_PASSWORD")
    if not password:
        if not sys.stdin.isatty():
            raise ReminderError("请通过环境变量 BIRTHDAY_PASSWORD 提供加密密码。")
        password = getpass.getpass("加密密码（不回显）：")
        if confirm and password != getpass.getpass("再次输入加密密码："):
            raise ReminderError("两次密码不一致。")
    if not password:
        raise ReminderError("加密密码不能为空。")
    return password


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    encrypt = commands.add_parser("encrypt", help="加密生日及收件人 JSON")
    encrypt.add_argument("--input", type=Path, default=Path("data.local.json"))
    encrypt.add_argument("--output", type=Path, default=Path("data.enc.json"))
    run = commands.add_parser("run", help="按 UTC+8 检查生日并提醒")
    run.add_argument("--data", type=Path, default=Path("data.enc.json"))
    run.add_argument("--dry-run", action="store_true", help="只显示数量，不发送邮件")
    run.add_argument("--date", type=date.fromisoformat, help="仅 dry-run 可用的测试日期 YYYY-MM-DD")
    test_mail = commands.add_parser("test-mail", help="假设指定同学今天过生日，实际发送标记为测试的邮件")
    test_mail.add_argument("--name", required=True, help="测试用姓名，不修改生日数据")
    test_mail.add_argument("--group", help="只发送给指定提醒组的收件人")
    source = test_mail.add_mutually_exclusive_group()
    source.add_argument("--data", type=Path, default=Path("data.enc.json"))
    source.add_argument("--local-data", type=Path, help="直接读取本地明文配置，无需解密密码")
    test_mail.add_argument("--dry-run", action="store_true", help="只检查配置，不连接 SMTP、不投递")
    test_mail.add_argument("--save-dir", type=Path, default=Path("outbox"), help="投递前保存真实 .eml 文件的目录")
    args = parser.parse_args(argv)
    if args.command == "run" and args.date and not args.dry_run:
        parser.error("--date 只能与 --dry-run 一起使用。")
    try:
        if args.command == "encrypt":
            if args.input.resolve() == args.output.resolve():
                raise ReminderError("输入和输出文件不能相同。")
            envelope = encrypt_config(read_json(args.input), get_password(confirm=True))
            try:
                args.output.write_text(json.dumps(envelope, indent=2) + "\n", encoding="utf-8")
            except OSError:
                raise ReminderError("无法写入加密文件。") from None
            print("加密完成。请只提交密文文件，保留本地明文用于后续编辑。")
            return 0
        if args.command == "test-mail":
            if not args.name.strip() or any(c in args.name for c in "\r\n"):
                raise ReminderError("测试姓名必须是非空的单行文字。")
            config = (parse_config(read_json(args.local_data)) if args.local_data
                      else decrypt_config(read_json(args.data), get_password()))
            group = select_group(config, args.group)
            today = today_utc8()
            people = (Person(args.name.strip(), (today.month, today.day)),)
            if args.dry_run:
                print(f"测试模拟运行：收件人 {len(group.recipients)} 个，未连接 SMTP、未投递。")
                return 0
            report = send_reminders(((group, people),), today, test=True, save_dir=args.save_dir)
            print("测试邮件已构造并保存为 .eml；实际生日数据未修改。")
            return print_delivery_report(report)
        config = decrypt_config(read_json(args.data), get_password())
        today = args.date or today_utc8()
        reminders = matching_groups(config, today)
        birthday_count = sum(len(people) for _, people in reminders)
        unknown = sum(person.birthday is None for group in config.groups for person in group.people)
        print(f"UTC+8 日期 {today}；有生日的提醒组 {len(reminders)} 个；今日生日 {birthday_count} 人；未知生日 {unknown} 条。")
        if args.dry_run:
            recipients = sum(len(group.recipients) for group, _ in reminders)
            print(f"模拟运行：目标收件人 {recipients} 个，未发送邮件。")
        elif reminders:
            return print_delivery_report(send_reminders(reminders, today))
        else:
            print("今天没有已知生日，无需发送邮件。")
        return 0
    except ReminderError as error:
        print(f"错误：{error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
