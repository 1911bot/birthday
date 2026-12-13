# 同学生日邮件提醒

Python + GitHub Actions，每天按北京时间（UTC+8）检查生日，使用真实邮箱的 SMTP 账号发送提醒。支持多个独立的提醒组，每组维护自己的生日名单和收件人；同一组当天的生日合并为一封邮件，只发给该组收件人。

提醒组名称、姓名、生日和收件邮箱一起用 AES-256-GCM 加密，密码通过 scrypt 派生密钥。仓库只保存 `data.enc.json`，Actions 读取 GitHub Secret，在内存中解密。SMTP 授权码和发件邮箱也通过 GitHub Secrets 配置。

## 独立的提醒名单

在 `data.local.json` 使用 `groups` 分别填写每组的生日和收件人。例如共同同学发给你和同学，私人朋友只提醒你：

```json
{
  "groups": [
    {
      "name": "共同同学",
      "birthdays": [["同学甲", "0216"], ["同学乙", "08-04"]],
      "recipients": ["me@example.com", "classmate@example.com"]
    },
    {
      "name": "我的朋友",
      "birthdays": [["朋友甲", "1213"], ["朋友乙", "NULL"]],
      "recipients": ["me@example.com"]
    }
  ]
}
```

这里的姓名和邮箱均为示例；完整模板见 [data.example.json](data.example.json)。

- 每个提醒组只读取自己的 `birthdays`，只发送给自己的 `recipients`。共同组不会收到私人朋友的生日。
- 同一个邮箱可加入多个组；如果两组同一天都有生日，该邮箱会分别收到两组邮件，正文注明对应名单。
- 组名称需非空且唯一；生日列表可为空，收件人至少一个。
- 一个组内的收件地址去重，每封邮件只有一个 `To`，不会暴露其他收件人。

原来的顶层 `birthdays`、`recipients` 仍兼容，自动视为一个“默认”组，现有密文可继续运行。迁移时，将原有两个列表放入 `groups` 的“共同同学”对象，再增加“我的朋友”对象及你的收件邮箱；不要同时保留顶层两个列表。修改本地名单后，用原来的强密码重新加密并提交新密文：

```bash
python birthday_reminder.py encrypt
```

日常 `run` 命令和 SMTP Secrets 配置无需改动，工作流会自动检查所有提醒组。

## 配置真实发件邮箱

在邮箱服务商处开启 SMTP 服务，按服务商要求获取 **SMTP 授权码或应用专用密码**。把它保存到 GitHub Secrets，无需在代码或聊天中填写。

进入仓库 **Settings → Secrets and variables → Actions → Secrets**：

| Secret | 内容 |
| --- | --- |
| `BIRTHDAY_PASSWORD` | 现有密文的加密密码 |
| `SMTP_HOST` | 服务商的 SMTP 主机名 |
| `SMTP_USERNAME` | SMTP 登录账号，通常是完整发件邮箱 |
| `SMTP_PASSWORD` | SMTP 授权码或应用专用密码 |
| `SMTP_PORT` | 可选；SSL 默认为 `465`，STARTTLS 默认为 `587` |
| `SMTP_FROM` | 可选；默认使用 `SMTP_USERNAME`，也可用服务商允许的发件别名 |

常用设置如下，以服务商对你的账号给出的配置为准：

| 发件邮箱 | `SMTP_HOST` | `SMTP_PORT` | `SMTP_SECURITY` |
| --- | --- | --- | --- |
| QQ 邮箱 | `smtp.qq.com` | `465` | `ssl` |
| 163 邮箱 | `smtp.163.com` | `465` | `ssl` |
| Gmail | `smtp.gmail.com` | `465` | `ssl` |
| Gmail（STARTTLS） | `smtp.gmail.com` | `587` | `starttls` |

`SMTP_SECURITY` 是 **Variables** 下的仓库变量，默认 `ssl`；使用 STARTTLS 时设为 `starttls`。两种模式都会验证 TLS 证书，账号认证在加密连接建立后进行。

### 使用 QQ 邮箱

1. 登录 QQ 邮箱网页版，在设置中找到 SMTP 服务，开启后按提示验证并生成 SMTP 授权码。
2. 打开仓库的 [Actions Secrets 设置](https://github.com/1911bot/birthday/settings/secrets/actions)，添加 `SMTP_HOST=smtp.qq.com`、`SMTP_USERNAME=你的完整 QQ 邮箱地址`、`SMTP_PASSWORD=刚生成的授权码`。
3. `SMTP_PORT` 可留空或设为 `465`；`SMTP_FROM` 留空，默认使用登录邮箱；`SMTP_SECURITY` 保持默认 `ssl`。如果之前设置了这些值，请按此处修正。
4. 保留现有 `BIRTHDAY_PASSWORD`，按下一节运行 Aman 测试邮件。

SMTP 授权码和 QQ 登录密码用途不同。授权码只保存在 GitHub Secrets 中，不要提交到仓库或贴进 Actions 日志。

现有 `data.enc.json` 可直接继续使用，**无需重新加密**。旧配置中的 `senders` 临时地址列表被忽略，`MAIL_FROM`、`MAIL_HELO` 已停用。邮件头与 SMTP 信封发件人统一使用 `SMTP_FROM` 或登录邮箱。

## 在 Actions 中验证

进入 **Actions → Birthday reminder → Run workflow**：

1. 保持 `dry_run` 勾选，验证密文解密和日期判断。模拟运行不会连接 SMTP，也不会验证账号能否登录。
2. 填写 `test_name=Aman`；多个提醒组时，还须填写 `test_group`，例如 `我的朋友`。取消 `dry_run`，只向这个组发送“假设 Aman 今天过生日”的测试邮件。
3. 确认实际收件后，日常保持 `test_name` 为空，脚本只在当天有人过生日时发信。

测试邮件带 `【测试】` 主题，正文说明是假设的生日，不修改真实数据。

工作流每天 **北京时间 08:17** 触发，UTC cron 为 `17 0 * * *`。GitHub 调度可能延迟，脚本按实际运行时的 UTC+8 日期判断。默认分支需要包含工作流和密文，并启用 Actions。辅助 Action 使用 Node.js 24，生日脚本使用 Python。

## 本地数据及加密

支持 Python 3.10+：

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
```

真实数据在 `data.local.json` 中，已被 Git 忽略。新配置使用前面的 `groups` 模板；下列旧格式也可继续使用，自动视为一个“默认”组：

```json
{
  "birthdays": [
    ["同学甲", "0216"],
    ["同学乙", "08-04"],
    ["同学丙", "NULL"]
  ],
  "recipients": ["you@example.com", "another@example.com"]
}
```

- 支持公历 `MMDD`、`MM-DD`，不需要出生年份；使用字符串保留开头的零。
- `"NULL"`、`null`、空字符串表示未知生日，会跳过。
- `0229` 仅在闰年 2 月 29 日提醒。
- 同一提醒组内相同收件地址去重，每封邮件只有一个 `To`，收件人看不到其他地址。

修改生日或收件人后，重新加密并提交密文：

```bash
python birthday_reminder.py encrypt
```

密码输入不回显。请使用密码管理器生成的长随机密码，并将同一密码保存在 `BIRTHDAY_PASSWORD`。修改密码后，也需要更新这个 Secret。真实明文、密码及 `.eml` 邮件不要提交。

## 本地运行

仅检查日期及数量，无需 SMTP 配置：

```bash
python birthday_reminder.py run --dry-run
python birthday_reminder.py run --dry-run --date 2026-02-16
python birthday_reminder.py test-mail --name Aman --group '我的朋友' --local-data data.local.json --dry-run
```

实际发送前，在本地环境中设置上表的 SMTP 环境变量。密码可通过终端隐藏输入，避免写入命令历史：

```bash
export SMTP_HOST='smtp.qq.com'
export SMTP_USERNAME='your-address@example.com'
read -r -s SMTP_PASSWORD
export SMTP_PASSWORD
python birthday_reminder.py test-mail --name Aman --group '我的朋友' --local-data data.local.json
```

请替换示例服务器和账号；读取授权码时输入不回显。`test-mail` 也可直接读取密文：

```bash
python birthday_reminder.py test-mail --name Aman --group '我的朋友'
python birthday_reminder.py run
```

`test-mail` 将指定组每位收件人的邮件先保存到 `outbox/recipient-1.eml`、`outbox/recipient-2.eml` 等文件，方便邮件客户端打开查看。目录和 `*.eml` 已被 Git 忽略。仅有一个组时可省略 `--group`；多个组时必须指定，避免把测试邮件误发给其他用户。`--date` 只允许用于模拟，正式运行固定使用实际 UTC+8 日期。

## 结果与失败处理

“SMTP 服务已接受”表示服务商接受了邮件，不保证已经进入收件箱。认证失败、连接失败或部分邮件被拒绝时，任务返回非零退出码；错误日志不会输出服务商的原始响应、授权码或邮箱地址。

某位收件人被拒绝时，会继续处理其他收件人。连接在传输时中断，会保留已接受数量，把当前邮件标记为结果未知，后续邮件标记为未尝试，不自动重发。同一天手动重跑可能再次发信，脚本不记录去重状态。

## 测试

```bash
python -m unittest discover -s tests -v
```

测试使用虚构数据和模拟 SMTP，覆盖加密兼容性、UTC+8、TLS、账号认证、跨组隔离、独立收件人与失败计数，不会发送真实邮件。
