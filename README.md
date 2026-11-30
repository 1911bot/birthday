# 同学生日邮件提醒

Python + GitHub Actions，每天按北京时间（UTC+8）检查生日。同一天过生日的同学合并为一封提醒，给每个收件人分别发送。

脚本构造完整的 MIME 邮件，查询收件邮箱域名的 MX 记录，然后通过 TCP 25 直接连接收件服务器，用 SMTP 的 `MAIL FROM`、`RCPT TO`、`DATA` 投递。支持 STARTTLS 的服务器会使用 TLS 并验证证书。无需发件邮箱的登录密码或授权码。

姓名、生日、收件邮箱和发件地址列表一起用 AES-256-GCM 加密，密码通过 scrypt 派生密钥。仓库只提交 `data.enc.json`，Actions 从 GitHub Secret 读取密码并在内存中解密。日志只显示数量、日期、收件人序号和经过处理的错误，不打印姓名或邮箱。

## 本地配置

支持 Python 3.10+，运行环境需要 `dig`（macOS 自带；Ubuntu 可安装 `dnsutils`）：

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
```

真实配置在 `data.local.json` 中，此文件已被 Git 忽略。已有配置请继续在本地维护。新建配置时使用以下格式，替换示例内容：

```json
{
  "birthdays": [
    ["同学甲", "0216"],
    ["同学乙", "08-04"],
    ["同学丙", "NULL"]
  ],
  "recipients": ["you@example.com", "another@example.com"],
  "senders": ["reminder-a@example.com", "reminder-b@example.net"]
}
```

- 支持公历 `MMDD`、`MM-DD`，不需要出生年份；日期使用字符串，保留开头的零。
- `"NULL"`、`null`、空字符串表示未知生日，会跳过。
- `0229` 仅在闰年 2 月 29 日提醒。
- 相同收件邮箱会去重；每封邮件只有一个 `To`，收件人看不到其他地址。
- `senders` 是可选的发件地址列表，按填写顺序去重。配置后按 UTC+8 日期每天轮换一个地址，同一天给所有收件人使用同一个地址；同一天重跑选择相同地址。日期每天推进，不以成功发送次数计数，无需在 GitHub Actions 保存轮换状态。
- 配置 `senders` 时优先使用它，不读取 `MAIL_FROM`。省略 `senders` 时保持原来的 `MAIL_FROM` 单地址方式。

## 加密和日常运行

```bash
python birthday_reminder.py encrypt
python birthday_reminder.py run --dry-run
python birthday_reminder.py run --dry-run --date 2026-02-16
```

加密时输入密码并确认，生成 `data.enc.json`。模拟运行需要同一个密码，也可通过环境变量 `BIRTHDAY_PASSWORD` 提供。假设密码为 `secret`，本地加密密码和 GitHub Secret 都使用同一个值；正式使用请自行设置长随机密码。

已配置 `senders` 时，直接检查当前 UTC+8 日期并实际投递：

```bash
python birthday_reminder.py run
```

使用单地址方式时，省略 `senders` 并设置发件地址：

```bash
export MAIL_FROM='reminder@your-domain.example'
python birthday_reminder.py run
```

请替换为你的发件地址。`MAIL_HELO` 可选，默认取当日所选发件地址的域名；它是 SMTP 握手使用的主机名。邮件头 `From`、SMTP 信封发件地址和 `Message-ID` 域名均使用当日所选地址。收件服务器通过 MX 自动查找，无需配置 SMTP 账号、服务器地址或授权码。

没有生日时不发邮件。`--dry-run` 不查询 MX、不连接邮件服务器；`--date` 仅供模拟，日常真实发送使用实际日期。修改配置或密码后，重新运行 `encrypt` 并更新仓库中的密文。

## 假设今天是 Aman 的生日，发送真实测试邮件

以下命令读取本地配置的 `recipients`，构造带有 `【测试】` 主题的真实邮件，再尝试直接投递：

```bash
python birthday_reminder.py test-mail --name Aman --local-data data.local.json
```

测试使用当天轮换到的发件地址；没有 `senders` 时，先设置 `MAIL_FROM`。邮件正文会说明这是“假设 Aman 今天过生日”的投递测试，实际生日数据保持原样。每位收件人的完整邮件会先保存到 `outbox/recipient-1.eml`、`outbox/recipient-2.eml` 等文件，可用邮件客户端打开查看。它们包含真实邮箱，`outbox/` 和 `*.eml` 已被 Git 忽略。

也可使用密文配置，或只检查而不投递：

```bash
python birthday_reminder.py test-mail --name Aman
python birthday_reminder.py test-mail --name Aman --local-data data.local.json --dry-run
```

## GitHub Actions

将本目录作为私有仓库的根目录上传，包含 `.github`、脚本、依赖、README 和生成的 `data.enc.json`。提交前确认本地明文、密码和 `.eml` 邮件没有加入版本控制。

进入 **Settings → Secrets and variables → Actions → Secrets**，添加：

| Secret | 内容 |
| --- | --- |
| `BIRTHDAY_PASSWORD` | 本地加密时使用的密码 |
| `MAIL_FROM` | 可选；仅在加密配置没有 `senders` 时用作单一发件地址 |

需要指定 SMTP 握手主机名时，在 **Variables** 添加 `MAIL_HELO`。

工作流在默认分支每天 **北京时间 08:17** 触发（UTC cron `17 0 * * *`）。GitHub 调度可能延迟，脚本按实际运行时的 UTC+8 日期判断。

手动运行时，`dry_run` 默认开启，只检查配置和日期。可在 `test_name` 填 `Aman`；关闭 `dry_run` 后会实际发送测试邮件。留空 `test_name` 则按真实生日执行。

## 投递结果与运行条件

运行机器必须能查询 DNS，并访问收件服务器的 TCP 25。GitHub 托管 runner 的网络条件也必须满足这一要求；工作流本身不能解除运行环境的网络限制。

MX 和对应 IP 可能变化，因此每次运行重新查询，同一轮中复用同域名的查询结果。长期缓存应遵循 DNS 的 TTL。

直投机器承担发件服务器的角色。收件方可能检查发件域名的 SPF/DKIM/DMARC、机器的反向 DNS 和 IP 信誉；仅填写一个 From 地址无法保证收件方接受。若收件方要求域名认证，需要在有合适网络、域名配置和邮件签名能力的发件服务器上运行。

临时邮箱常只提供收信能力，并不授权当前机器替该域名发信。轮换地址不会改变发送 IP，也不会获得 SPF/DKIM 授权；使用不受信任的域名还可能降低投递率。请使用有发信授权的地址，脚本不注册邮箱或随机编造地址。

日志中的“收件服务器已接受”表示 SMTP DATA 收到成功响应，不代表已进入收件箱。DNS 失败、连接被禁或被拒收会返回非零退出码，且不会计作成功。永久拒收或邮件传输阶段连接中断时不自动换 MX 重发，以免重复投递；其他收件人仍会继续处理。一次投递和它的 MX 重试使用相同的发件地址。

同一天手动重跑会再次发送，脚本不记录已发送状态。

## 测试

```bash
python -m unittest discover -s tests -v
```

测试使用虚构数据、模拟 DNS 和模拟 SMTP，不会连接真实邮件服务。
