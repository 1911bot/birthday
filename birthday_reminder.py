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
import subprocess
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
class Config:
    people: tuple[Person, ...]
    recipients: tuple[str, ...]
    senders: tuple[str, ...] = ()


@dataclass(frozen=True)
class DeliveryIssue:
    recipient_number: int
    reason: str


@dataclass(frozen=True)
class DeliveryReport:
    accepted: int
    issues: tuple[DeliveryIssue, ...]


class StopDelivery(ReminderError):
    """收件服务器明确拒收，或投递结果未知；不能自动换 MX 重发。"""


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


def parse_config(data: object) -> Config:
    if not isinstance(data, dict) or not isinstance(data.get("birthdays"), list):
        raise ReminderError("配置必须包含 birthdays 数组。")
    people = []
    for position, row in enumerate(data["birthdays"], 1):
        if not isinstance(row, list) or len(row) != 2:
            raise ReminderError(f"birthdays 第 {position} 条须为 [姓名, 生日]。")
        name, birthday = row
        if not isinstance(name, str) or not name.strip() or any(c in name for c in "\r\n"):
            raise ReminderError(f"birthdays 第 {position} 条的姓名无效。")
        people.append(Person(name.strip(), parse_birthday(birthday, position)))
    recipients = data.get("recipients")
    if not isinstance(recipients, list) or not recipients:
        raise ReminderError("recipients 必须是至少包含一个邮箱的数组。")
    for position, recipient in enumerate(recipients, 1):
        if not valid_email(recipient):
            raise ReminderError(f"recipients 第 {position} 个邮箱无效，请使用普通邮箱地址。")
    senders = data.get("senders", [])
    if "senders" in data and (not isinstance(senders, list) or not senders):
        raise ReminderError("senders 必须是至少包含一个发件邮箱的数组；使用 MAIL_FROM 时请省略该字段。")
    for position, sender in enumerate(senders, 1):
        if not valid_email(sender):
            raise ReminderError(f"senders 第 {position} 个邮箱无效，请使用普通邮箱地址。")
    return Config(tuple(people), tuple(dict.fromkeys(recipients)), tuple(dict.fromkeys(senders)))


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


def birthday_people(config: Config, today: date) -> tuple[Person, ...]:
    return tuple(person for person in config.people if person.birthday == (today.month, today.day))


def required_env(name: str) -> str:
    value = os.environ.get(name)
    if not value:
        raise ReminderError(f"请设置环境变量 {name}。")
    return value


def make_message(people: tuple[Person, ...], today: date, sender: str, recipient: str,
                 *, test: bool = False) -> EmailMessage:
    message = EmailMessage(policy=SMTP_POLICY)
    message["Subject"] = f"{'【测试】' if test else ''}生日提醒：{today:%m月%d日}（UTC+8）"
    message["From"] = Address(display_name="生日提醒", addr_spec=sender)
    message["To"] = recipient
    message["Date"] = format_datetime(datetime.now(UTC8))
    message["Message-ID"] = make_msgid(domain=sender.rsplit("@", 1)[1])
    names = "\n".join(f"- {person.name}" for person in people)
    note = "【测试邮件】本邮件假设以下同学今天过生日，用于验证邮件投递；不会修改实际生日数据。\n\n" if test else ""
    message.set_content(f"{note}今天是北京时间 {today:%Y-%m-%d}（UTC+8）。\n\n以下同学今天过生日：\n{names}\n\n记得送上生日祝福！\n",
                        cte="quoted-printable")
    return message


def mail_identity(config: Config, today: date) -> tuple[str, str]:
    # 日期确定当日发件地址，Actions 无需持久化计数，同一天重试也不会换地址。
    if config.senders:
        sender = config.senders[(today.toordinal() - 1) % len(config.senders)]
    else:
        sender = required_env("MAIL_FROM")
    if not valid_email(sender):
        raise ReminderError("MAIL_FROM 必须是有效的发件邮箱地址。")
    helo = os.environ.get("MAIL_HELO") or sender.rsplit("@", 1)[1]
    if not valid_hostname(helo):
        raise ReminderError("MAIL_HELO 必须是有效的完整域名。")
    return sender, helo


def valid_hostname(host: str) -> bool:
    return (len(host) <= 253 and "." in host and all(
        re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?", label)
        for label in host.split(".")
    ))


def resolve_mx(domain: str) -> tuple[str, ...]:
    """使用系统 dig 查询 MX，失败时不会把查询失败误当成没有 MX。"""
    if not valid_hostname(domain):
        raise ReminderError("收件邮箱的域名无效。")
    try:
        result = subprocess.run(
            ["dig", "+time=3", "+tries=1", "+noall", "+comments", "+answer", domain, "MX"],
            capture_output=True, text=True, timeout=5,
        )
    except FileNotFoundError:
        raise ReminderError("未安装 dig；Ubuntu 请安装 dnsutils。") from None
    except subprocess.TimeoutExpired:
        raise ReminderError("MX 查询超时。") from None
    except OSError:
        raise ReminderError("无法执行 MX 查询。") from None
    diagnostic = (result.stdout + result.stderr).lower()
    if "not permitted" in diagnostic or "permission denied" in diagnostic:
        raise ReminderError("运行环境禁止 DNS 网络操作，无法查询 MX。")
    status = re.search(r"status: ([A-Z0-9]+)", result.stdout)
    if result.returncode or status is None:
        raise ReminderError("MX 查询失败，未收到有效 DNS 响应。")
    if status.group(1) != "NOERROR":
        raise ReminderError(f"MX 查询失败，DNS 状态 {status.group(1)}。")
    records = []
    for line in result.stdout.splitlines():
        if line.startswith(";"):
            continue
        fields = line.split()
        if len(fields) >= 6 and fields[2:4] == ["IN", "MX"]:
            host = fields[5].rstrip(".").lower()
            if not host:
                raise ReminderError("收件域名声明 Null MX，不接收邮件。")
            if not fields[4].isdigit() or not valid_hostname(host):
                raise ReminderError("收到无效的 MX 记录。")
            records.append((int(fields[4]), host))
    # RFC 5321：NOERROR 且无 MX 时，将域名自身作为隐式 MX。
    return tuple(dict.fromkeys(host for _, host in sorted(records))) or (domain,)


def deliver_to_mx(message: EmailMessage, sender: str, recipient: str, host: str, helo: str) -> None:
    client = None
    transferring = False
    try:
        client = smtplib.SMTP(host, 25, local_hostname=helo, timeout=10)
        client.ehlo_or_helo_if_needed()
        if client.has_extn("starttls"):
            client.starttls(context=ssl.create_default_context())
            client.ehlo_or_helo_if_needed()
        transferring = True
        refused = client.send_message(message, from_addr=sender, to_addrs=[recipient])
        if refused:
            raise smtplib.SMTPRecipientsRefused(refused)
    except smtplib.SMTPRecipientsRefused as error:
        codes = [value[0] for value in error.recipients.values()]
        code = codes[0] if codes else 550
        error_type = StopDelivery if any(value >= 500 for value in codes) else ReminderError
        raise error_type(f"收件方拒绝收件地址（SMTP {code}）。") from None
    except smtplib.SMTPResponseException as error:
        error_type = StopDelivery if error.smtp_code >= 500 else ReminderError
        raise error_type(f"收件服务器拒绝投递（SMTP {error.smtp_code}）。") from None
    except (smtplib.SMTPException, OSError) as error:
        if transferring:
            raise StopDelivery("邮件传输阶段连接中断，结果未知；为避免重复，没有自动重发。") from None
        if isinstance(error, PermissionError):
            raise ReminderError("运行环境禁止建立 TCP 25 连接。") from None
        raise ReminderError(f"无法连接 MX 或完成 SMTP/TLS 握手（{type(error).__name__}）。") from None
    finally:
        if client is not None:
            try:
                client.quit()
            except (smtplib.SMTPException, OSError):
                client.close()  # DATA 已被接受时，QUIT 失败不能触发重发。


def deliver_message(message: EmailMessage, sender: str, recipient: str, hosts: tuple[str, ...], helo: str) -> None:
    last_error = ReminderError("没有可用的 MX 服务器。")
    for host in hosts:
        try:
            deliver_to_mx(message, sender, recipient, host, helo)
            return
        except StopDelivery:
            raise
        except ReminderError as error:
            last_error = error
    raise last_error


def send_reminders(config: Config, people: tuple[Person, ...], today: date,
                   *, test: bool = False, save_dir: Path | None = None) -> DeliveryReport:
    sender, helo = mail_identity(config, today)
    messages = [make_message(people, today, sender, recipient, test=test) for recipient in config.recipients]
    if save_dir is not None:
        try:
            save_dir.mkdir(parents=True, exist_ok=True)
            for number, message in enumerate(messages, 1):
                (save_dir / f"recipient-{number}.eml").write_bytes(message.as_bytes())
        except OSError:
            raise ReminderError("无法保存待投递的 .eml 邮件文件。") from None
    accepted, issues = 0, []
    cache: dict[str, tuple[str, ...] | ReminderError] = {}
    for number, (recipient, message) in enumerate(zip(config.recipients, messages), 1):
        domain = recipient.rsplit("@", 1)[1].lower()
        try:
            if domain not in cache:
                try:
                    cache[domain] = resolve_mx(domain)
                except ReminderError as error:
                    cache[domain] = error
            hosts = cache[domain]
            if isinstance(hosts, ReminderError):
                raise hosts
            deliver_message(message, sender, recipient, hosts, helo)
            accepted += 1
        except ReminderError as error:
            issues.append(DeliveryIssue(number, str(error)))
    return DeliveryReport(accepted, tuple(issues))


def print_delivery_report(report: DeliveryReport) -> int:
    print(f"收件服务器已接受 {report.accepted} 封；未确认被接受 {len(report.issues)} 封。")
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
    source = test_mail.add_mutually_exclusive_group()
    source.add_argument("--data", type=Path, default=Path("data.enc.json"))
    source.add_argument("--local-data", type=Path, help="直接读取本地明文配置，无需解密密码")
    test_mail.add_argument("--dry-run", action="store_true", help="只检查配置，不查询 MX、不投递")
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
            today = today_utc8()
            people = (Person(args.name.strip(), (today.month, today.day)),)
            if args.dry_run:
                print(f"测试模拟运行：收件人 {len(config.recipients)} 个，未查询 MX、未投递。")
                return 0
            report = send_reminders(config, people, today, test=True, save_dir=args.save_dir)
            print("测试邮件已构造并保存为 .eml；实际生日数据未修改。")
            return print_delivery_report(report)
        config = decrypt_config(read_json(args.data), get_password())
        today = args.date or today_utc8()
        people = birthday_people(config, today)
        unknown = sum(person.birthday is None for person in config.people)
        print(f"UTC+8 日期 {today}；今日生日 {len(people)} 人；未知生日 {unknown} 条。")
        if args.dry_run:
            print(f"模拟运行：收件人 {len(config.recipients)} 个，未发送邮件。")
        elif people:
            return print_delivery_report(send_reminders(config, people, today))
        else:
            print("今天没有已知生日，无需发送邮件。")
        return 0
    except ReminderError as error:
        print(f"错误：{error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
