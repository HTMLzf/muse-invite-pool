# Muse 邀请码共享池

免费领取和分享 Muse 邀请码的独立社区互助池，跑在 Cloudflare Workers + D1 上，免费额度内即可运营。

- 领取：优先发放被领取次数最少的邀请码，轮换发放，一键复制
- 反馈：兑换成功 / 已失效，失败两次的码自动移出抽取
- 分享：提交 6 位邀请码和剩余次数，重复提交同一码可更新次数
- 无账号系统，不收集个人信息；防刷只保存 IP 的 SHA-256 哈希
- 可选 Cloudflare Turnstile 人机验证，默认关闭

> 披露：这是独立社区项目，与 Meta 无关。邀请码完全免费，请勿付费买码，也不要向任何人提供密码或验证码。你兑换成功时，分享邀请码的人也会获得相应奖励。奖励及条款以 Muse 邀请/兑换页面显示为准。

## 技术

Cloudflare Worker（`src/index.js`，无运行时依赖，页面和 API 都在里面）+ D1 数据库（`schema.sql`）。本地测试用 Node 自带断言和 Mock D1，不需要安装任何包。

## 本地运行和测试

```bash
npm test          # 运行逻辑测试
npm run check     # 语法检查
npm install       # 安装 wrangler（仅开发/部署工具）
npm run db:schema:local
npm run db:seed:local
npm run dev       # 本地预览
```

## 部署到 Cloudflare（一步步）

还没有 Cloudflare 账号的话，先到 [dash.cloudflare.com/sign-up](https://dash.cloudflare.com/sign-up) 用邮箱注册一个免费账号（注册要你本人填邮箱和密码，并完成邮箱验证）。

1. 安装依赖并登录 Wrangler：

   ```bash
   npm install
   npx wrangler login
   ```

   浏览器会打开 Cloudflare 授权页，点同意即可。

2. 创建 D1 数据库：

   ```bash
   npm run db:create
   ```

   命令输出里有一段 `database_id = "..."`，把这个 ID 填进 `wrangler.toml`，替换掉 `REPLACE_WITH_YOUR_D1_DATABASE_ID`。

3. 把表结构和初始邀请码写入线上数据库：

   ```bash
   npm run db:schema
   npm run db:seed
   ```

   `seed.sql` 里是站长本人的三个邀请码（每个剩余 3 次）。不想预置的话跳过 `db:seed`，或先改掉里面的码。

4. 部署：

   ```bash
   npm run deploy
   ```

   部署成功后会给出一个 `https://muse-invite-pool.<你的子域名>.workers.dev` 地址，这就是公开网站。

5. 打开网址验证：抽一个码、复制、点一次反馈，再提交一个测试码确认流程通。测试码可以用下面的命令删掉。

## 可选配置

### 自定义域名

在 Cloudflare 控制台进入 Workers & Pages → muse-invite-pool → Settings → Domains & Routes，添加你已托管在 Cloudflare 的域名即可，证书会自动签发。

### Turnstile 人机验证（防刷，默认关闭）

池子被机器人灌垃圾码时再开：

1. 在 Cloudflare 控制台的 Turnstile 页面新建一个 widget，记下 site key 和 secret key。
2. 把 `wrangler.toml` 里注释掉的 `[vars]` 两行取消注释，填入 site key。
3. 设置密钥（不要把密钥写进代码或提交到 GitHub）：

   ```bash
   npx wrangler secret put TURNSTILE_SECRET_KEY
   ```

4. 重新 `npm run deploy`。之后提交表单会显示人机验证，后端会校验 token。

### IP 哈希盐（建议设置）

```bash
npx wrangler secret put IP_HASH_SALT
```

随便填一串随机字符即可，让限流表里的 IP 哈希无法被反查。

## API

| 接口 | 说明 |
| --- | --- |
| `GET /api/draw` | 抽一个码：`active`、剩余大于 0、失败少于 2 次的码里，被领取次数最少、其次最久没被抽到的优先。返回 `code` 和 `remaining`，同时领取计数加一。 |
| `POST /api/submit` | 提交或更新邀请码。JSON：`{"code":"ABC123","remaining":3}`。码必须是 6 位大写字母数字（小写会自动转大写），剩余次数 1 到 30 的整数。每 IP 每小时最多 10 次。 |
| `POST /api/report` | 反馈兑换结果。JSON：`{"code":"ABC123","result":"worked"}` 或 `"failed"`。`worked` 时剩余次数减一（不低于 0）；`failed` 累计两次后该码不再被抽到。每 IP 每小时最多 30 次。 |
| `GET /api/stats` | 池子汇总：码总数、可领取数、剩余总次数、领取/成功/失败总计数。 |

## 日常维护

用 Wrangler 直接操作线上数据库，例如：

```bash
# 查看池中所有码
npx wrangler d1 execute muse-invite-pool --remote \
  --command "SELECT code, remaining, claimed, worked, failed, status FROM codes ORDER BY claimed"

# 手动更新某个码的剩余次数
npx wrangler d1 execute muse-invite-pool --remote \
  --command "UPDATE codes SET remaining = 2, status = 'active' WHERE code = 'ABC123'"

# 删除垃圾码或测试码
npx wrangler d1 execute muse-invite-pool --remote \
  --command "DELETE FROM codes WHERE code = 'ABC123'"
```

邀请码用完后请及时更新剩余次数或删除，避免访客抽到失效码。剩余次数以 Muse 邀请页显示为准。

## 兑换说明（给访客）

先保存邀请码，再加入 Muse；新用户必须在加入后 48 小时内手动填码兑换，只打开加入链接不算兑换。手机 App：设置 > Redeem referral code；网页版：Settings > General > Usage > Redeem invite code。一个账号只能兑换一次，超过 48 小时兑换入口会消失。邀请码不能绕过地区可用性限制。
