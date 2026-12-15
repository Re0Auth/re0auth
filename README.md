# Re0Auth

Re0Auth 是一个面向音游工具/机器人开发者与自托管运维者的单二进制身份与委托授权网关（Rust + SQLite + 内嵌 SvelteKit 前端），用于避免每个下游应用或 Bot 重复收集并维护玩家的游戏账号登录态；它通过对下游提供标准 OAuth 2.0 / OIDC 授权中心与统一数据网关、对上游作为联邦客户端管理绑定凭据，让玩家一次绑定后即可按需授权给多个下游应用并随时单独撤销。

## 效果演示

下面使用仓库内置的零依赖 Python 下游机器人样例 [`examples/python/re0auth_bot.py`](examples/python/re0auth_bot.py)，演示完整的「设备流授权 → 调网关取数 → 撤销令牌」闭环（以下输入参数与输出均为**样例数据**，不包含真实密钥或玩家凭据）：

```sh
python3 examples/python/re0auth_bot.py \
  --issuer http://127.0.0.1:8080 \
  --client-id <client_id> \
  --connector phihub \
  --resource save_info \
  --scope "openid profile phigros.phihub.read"
```

运行后终端会输出授权链接与设备码，用户在浏览器打开并批准后，脚本自动换取令牌、请求网关并撤销：

```text
1. 打开下面的地址，输入设备码：
   http://127.0.0.1:8080/device?user_code=ABCD-EFGH
   设备码：ABCD-EFGH
   有效期：600 秒
2. 已拿到访问令牌（不打印，避免进日志）
3. 网关返回的归一化信封：
   upstream   = phihub
   fetched_at = 2026-12-15T02:30:00Z
   stability  = normalized
   data       = {"player_id": "example-player", "rks": 15.82}
4. 已撤销令牌；再调用网关会得到 401 invalid_token
```

完整的机器人接入步骤与常见协议细节见 [`examples/python/README.md`](examples/python/README.md)，所有 HTTP 接口与数据结构定义以仓库根目录的 [`openapi.json`](openapi.json) 为准。

## 功能与边界

### 已实现能力

- **标准 OAuth 2.0 / OIDC 授权中心**：支持授权码流、同意页、刷新令牌、设备授权流（RFC 8628）、令牌内省（Introspection）与撤销（RFC 7009）。
- **多外部身份源登录**：通过 `[[identity_providers]]` 接入外部 OIDC / OAuth2 ，支持多登录方式绑定与新用户引导页（`/onboarding`）。
- **声明式上游连接器与数据网关**：通过 `[[connectors]]` 注册上游 JSON 资源（`/api/v1/upstreams/{connector}/{resource}`）与二进制资产（`/api/v1/assets/{connector}/{resource}`），支持字段归一化视图（`view`）、游标/本地分页、参数白名单、响应缓存与分层限流。
- **单二进制内嵌 Web 界面**：编译期嵌入 SvelteKit 静态 SPA，提供 `/login`、`/consent`、`/device`、`/account`（上游绑定与客户端授权管理）与 `/admin`（总览、客户端、用户、绑定、审计、连接器管理），支持 `zh-CN` / `en` 双语切换与主题切换。
- **运维与安全机制**：SQLite 持久化、主密钥加密存储上游凭据、CLI 密钥轮换（`rotate-signing-key` / `rotate-credentials`）、配置静态校验（`--check-config`）、`/healthz` 与 `/readyz` 健康探针，以及可选的 Prometheus `/metrics`（默认关闭）。

### 当前边界与限制

- **单机存储模型**：面向单机自托管（SQLite），不内置多节点分布式存储或集群状态同步。
- **不内置 TLS 终止**：服务只监听明文 HTTP，对外提供服务时需置于反向代理之后由代理处理 TLS 与 HSTS，并显式配置 `server.trusted_proxies`。

## 快速开始

### 前置条件

- **Docker 部署**：Docker（官方镜像支持 `linux/amd64` 与 `linux/arm64`，容器内以非 root UID/GID `65532` 运行）以及 `openssl`（用于生成主密钥）。
- **从源码构建（可选）**：Rust `1.100.0`（见 [`rust-toolchain.toml`](rust-toolchain.toml)，MSRV `1.98` / edition `2024`）、Node.js `>= 24` 与 `pnpm 11.8.0`（见 [`web/package.json`](web/package.json)）；Linux 下编译 `aws-lc-sys` 另需 `cmake` 与 `perl`。

### 方式一：Docker 启动（推荐）

#### 1. 拉取镜像

两个仓库内容完全一致（同一 digest）：

```sh
# 国内镜像
docker pull docker.cnb.cool/r-0semi/re0auth:latest

# 国际镜像
docker pull ghcr.io/re0auth/re0auth:latest
```

#### 2. 准备数据目录与主密钥

主密钥必须预先生成，服务不会自动创建主密钥（签名密钥 `signing-key.pem` 在首次启动时会自动生成，也可预先生成）；**切勿将任何密钥文件提交到仓库**：

```sh
umask 077
mkdir -p data/keys

# 生成 32 字节主密钥（64 位 hex）；丢失后已加密的上游凭据将无法恢复
openssl rand -hex 32 > data/keys/master.key
chmod 600 data/keys/master.key

# 容器进程以 UID/GID 65532 运行，数据目录需归属该用户
sudo chown -R 65532:65532 data
```

#### 3. 启动容器

下面示例直接复用镜像内置的 [`config.docker.toml`](config.docker.toml)，并通过环境变量把 `issuer` 设为对外访问地址（多服务编排也可直接参考 [`docker-compose.yml`](docker-compose.yml)）：

```sh
docker run -d --name re0auth \
  -p 127.0.0.1:8080:8080 \
  -v "$PWD/data:/app/data" \
  -e RE0AUTH_SERVER__ISSUER=https://auth.example.com \
  docker.cnb.cool/r-0semi/re0auth:latest
```

#### 4. 验证服务状态

分别检查进程存活探针与数据库就绪探针：

```sh
curl -fsS http://127.0.0.1:8080/healthz
curl -fsS http://127.0.0.1:8080/readyz
```

启动成功时，`/healthz` 返回 `ok`，`/readyz` 返回 `ready`。

#### 5. 创建首个管理员并获取一次性会话

新建用户默认为普通角色 `user`，必须显式指定 `--role admin`：

```sh
docker exec re0auth /app/re0auth-server --config /app/config.toml \
  admin create-user --display-name admin --role admin

docker exec re0auth /app/re0auth-server --config /app/config.toml \
  admin create-session --user-id <上一步输出的 user_id>
```

`create-session` 打印的会话 Cookie 仅显示一次，请立即在浏览器中使用它登录 `/account` 与 `/admin`，不要将其写入持久化日志。

### 方式二：从源码构建

```sh
git clone https://github.com/Re0Auth/re0auth.git
cd re0auth
sh tools/build-all.sh
```

`tools/build-all.sh` 会先在 `web/` 中执行 `pnpm install --frozen-lockfile && pnpm run build`，再以 release 模式编译 `re0auth-server`；最终生成的二进制文件自带前端静态资源，运行期不再依赖 Node.js。

准备配置文件并启动：

```sh
cp config.example.toml config.toml
# 按需编辑 config.toml 并生成 data/master.key 后启动：
./target/release/re0auth-server --config config.toml
```

## 配置与用法

- **配置模板与优先级**：完整配置说明见 [`config.example.toml`](config.example.toml)，容器默认配置见 [`config.docker.toml`](config.docker.toml)，Docker Compose 示例见 [`docker-compose.yml`](docker-compose.yml)。优先级为 **环境变量 `RE0AUTH_*` > 配置文件 > 默认值**（层级用双下划线分隔，例如 `RE0AUTH_SERVER__ISSUER`、`RE0AUTH_DATABASE__URL`）。
- **对外地址（Issuer）**：首次对外提供服务前务必将 `server.issuer` 设为实际公网访问地址；上线后再更改会导致已签发的令牌全部失效。
- **反向代理信任**：默认不信任任何 `X-Forwarded-For`。当部署在反向代理后方时，需在 `server.trusted_proxies` 中显式填写代理网段（例如 `["172.16.0.0/12"]`）；`0.0.0.0/0` 会被配置校验拒绝。
- **凭据安全注入**：外部 IdP 与 Connector 的 `client_secret` 或上游请求头密钥建议使用 `*_file`（如 `client_secret_file = "/run/secrets/..."`）或环境变量注入，不要明文写入示例或版本库。
- **配置静态校验**：修改配置后，可先运行不读取密钥文件的静态结构检查：

```sh
docker run --rm -v "$PWD/config.toml:/app/config.toml:ro" \
  docker.cnb.cool/r-0semi/re0auth:latest --config /app/config.toml --check-config
```

如需运行下游机器人示例或调试 API 接入，请参阅 [`examples/python/README.md`](examples/python/README.md) 与 [`openapi.json`](openapi.json)。

## 测试与参与贡献

仓库根目录的 [`justfile`](justfile) 定义了本地与 CI 一致的验证闸门（前提：已构建 `web/build`）：

```sh
# 完整本地检查：fmt + clippy + workspace test + 架构测试 + 配置校验
just check

# 按需运行单项检查
just arch          # cargo test -p re0auth-archtest -- --nocapture
just web           # 前端依赖安装、svelte-check 与构建
just e2e           # Playwright 浏览器 E2E 测试（需先安装 chromium）
```

欢迎通过 GitHub Issues 与 Discussions 提交问题反馈或改进建议。提交代码前请先阅读：

- [`CONTRIBUTING.md`](CONTRIBUTING.md)：分层架构约束、架构白名单登记要求、禁止 `unsafe`、提交说明须附带 `Signed-off-by`（`git commit -s`），以及项目许可与换牌约定。
- [`AGENTS.md`](AGENTS.md)：AI 协作者与本地/云端执行约定。

## 许可

本项目采用 **AGPL-3.0-or-later** 开源许可，完整条款见 [`LICENSE`](LICENSE)；贡献授权与换牌约定见 [`CONTRIBUTING.md`](CONTRIBUTING.md)。
