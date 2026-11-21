# DNS 转发实验（FastAPI + dnslib）

采集程序只连接 IPv6 地址；对仅支持 IPv4 的仪器，访问走已有的 NAT64 网关。
终端向同一个 DNS 地址发起 UDP **A / AAAA** 查询，本服务按**可热更新的后缀规则**
把查询转发到不同上游解析器；AAAA 缺失时按 **NAT64 /96 前缀**用同名 A 记录合成
AAAA。规则和 NAT64 前缀都通过 FastAPI 提供的 HTTP 接口在 `/docs` 页面维护。

## 架构

```
终端 (UDP A / AAAA 查询)
      │ 127.0.0.1:5300/udp
      ▼
┌─────────────────────────────── dns_forwarder ───────────────────────────────┐
│ UDP 协议层 (asyncio DatagramEndpoint)                                        │
│   ├─ 仅接受 A / AAAA 查询，其他类型返回 REFUSED；畸形报文直接丢弃             │
│   ├─ 规则匹配：最长 DNS 后缀优先，无匹配走 default_upstream                   │
│   ├─ 缓存层：A / 原生 AAAA / 带 SOA 的 NXDOMAIN 原文缓存；AAAA 空答复        │
│   │   (NODATA+SOA) 与合成原料（IPv4 地址）分别缓存，按 TTL 过期               │
│   ├─ NAT64 合成：NODATA+SOA → 补查同名 A → 按当前 /96 前缀合成 AAAA          │
│   └─ 在途查询：每个查询一个 loop 任务，每次上游尝试一个独立 UDP socket        │
│ FastAPI 控制面 (0.0.0.0:8080)：/docs、/rules、/nat64、/cache、/inflight、/stats│
└──────────────┬───────────────────────────────────┬──────────────────────────┘
               ▼                                     ▼
        upstream-a:5353/udp                    upstream-b:5353/udp
        (mock_upstream, 可延迟应答)            (mock_upstream, 可延迟应答)
        控制面 8090                             控制面 8091
```

所有组件运行在同一个 asyncio 事件循环里（转发器内部），因此规则更新、前缀更新、
缓存失效、在途查询改投都在同一次 API 调用中同步完成，**不等待任何上游应答**。

## 关键语义与实现方式

| 需求 | 实现 |
| --- | --- |
| 最长后缀匹配，无匹配走默认上游 | `dns_forwarder/rules.py` 的 `Matcher.match`，规则不可变快照 + 单调版本号 |
| 按 TTL 缓存 A / 原生 AAAA 答复 | 取应答区最小 TTL；命中缓存时按已存放时间递减所有 RR 的 TTL（跳过 EDNS OPT） |
| 缓存带 SOA 的 NXDOMAIN | RFC 2308：负向 TTL = min(SOA RR TTL, SOA MINIMUM)；无 SOA 的 NXDOMAIN、A 的 NODATA、SERVFAIL、TTL=0 一律不缓存 |
| 原生 AAAA 与 NXDOMAIN 直接返回 | 上游应答含 AAAA 记录或为 NXDOMAIN 时原文转发、原文缓存，不触发补查 |
| 仅 NODATA+SOA 才合成 AAAA | `service.py::_is_synthesis_trigger`：NOERROR、应答区为空、授权区带 SOA 三者同时满足才进入补查阶段 |
| 用同名 A 记录合成 AAAA | 补查阶段向当前规则选出的上游发 A 查询（A 缓存有仍有效的正向答复时直接复用），把每个 IPv4 地址映射进 NAT64 /96 前缀低 32 位 |
| 合成 TTL 取两份答复较短的剩余有效期 | `min(A 答复剩余有效期, NODATA 负向剩余有效期)`；合成缓存条目与最先过期的原料同时失效 |
| 补查失败或空答复已过期 → SERVFAIL | 补查超时/IO 错误/上游错误码，或合成时 NODATA 基准的剩余有效期 ≤ 0，均回 SERVFAIL |
| 补查得到空 NOERROR → 返回仍有效的原空答复 | 缓存的 NODATA 条目原文回写（SOA TTL 照旧递减）；若基准已过期则 SERVFAIL |
| 在 /docs 更新 NAT64 /96 前缀 | `GET/PUT /nat64`；仅接受 IPv6 /96，非法值 422 |
| 前缀更新立即作用于缓存命中与在途查询 | 合成条目只存 IPv4 原料、不存合成结果，前缀在应答时读取；更新无需清缓存，原生答复条目完全不受影响 |
| 改规则不等上游、立即生效 | `PUT/POST/DELETE /rules` 在规则锁内同步执行 diff，立即返回失效/改投计数 |
| 改走其他上游的域名立即停用旧缓存 | diff 对比每个缓存条目“产生它的上游”与新规则选出的上游，不同即驱逐；上游未变的条目保留原过期时间 |
| 在途查询随即改投新上游 | 取消当前 attempt 任务并关闭其 socket，loop 任务按新规则重选上游重新发起 |
| 补查 A 时规则改走另一上游 → 从新上游重查 AAAA | 补查尝试被取消后，loop 发现 NODATA 基准的上游与新规则不匹配，丢弃基准并向新上游重发 AAAA，再在新上游补查 A |
| 丢弃迟到的旧应答 | 每次 attempt 使用一次性 socket，取消即关闭，旧上游迟到报文被内核丢弃；另有一层“应答上游 ≠ 当前规则上游则丢弃”的防御检查（`stale_replies_discarded`） |
| 上游超时或失败返回 SERVFAIL | `UPSTREAM_TIMEOUT`（默认 2s）超时、socket/ICMP 错误、应答无法解析均回 SERVFAIL，且不缓存、不忙等重试 |
| 上游未变的域名继续命中原缓存 | 失效判定只看上游端点是否变化，TTL 窗口不重置 |

## HTTP 接口（交互式文档：`http://127.0.0.1:8080/docs`）

| 方法 | 路径 | 说明 |
| --- | --- | --- |
| GET | `/rules` | 查看当前规则集 |
| PUT | `/rules` | 整体替换规则集，body：`{"default_upstream": "host:port", "rules": [{"suffix": "lab.example.com", "upstream": "host:port"}]}` |
| POST | `/rules` | 新增/更新单条后缀规则 |
| DELETE | `/rules/{suffix}` | 删除单条后缀规则（默认规则不可删） |
| GET | `/nat64` | 查看当前 NAT64 合成前缀 |
| PUT | `/nat64` | 更新合成前缀，body：`{"prefix": "64:ff9b::/96"}`（仅接受 IPv6 /96；立即生效，不清缓存） |
| GET | `/cache` | 缓存条目（raw / nodata / synth）与剩余 TTL；synth 条目可见 IPv4 原料 |
| POST | `/cache/flush` | 清空缓存 |
| GET | `/inflight` | 在途查询、所处阶段（query / supplement-a）、当前上游、尝试次数 |
| GET | `/stats` | 计数器（查询、命中、合成、补查、改投、取消、SERVFAIL、超时、前缀更新等） |
| GET | `/health` | 存活探针 |

上游控制面（模拟上游）：`PUT /records/{qname}` 配置记录（`addresses` 为 A、
`aaaa_addresses` 为 AAAA；某类记录缺失时按 RFC 2308 回 NODATA+SOA）、
`POST /delay` 配置逐域名/逐类型（`name.|A`）/全局应答延迟、`GET /counters`
查询统计（含按 qtype 拆分的 `by_name_qtype`）。

## 用 Docker Compose 启动

```bash
docker compose up --build
# 转发器：127.0.0.1:5300/udp，规则/前缀 API：http://127.0.0.1:8080/docs
# 上游 A 控制面：http://127.0.0.1:8090，上游 B：http://127.0.0.1:8091
```

查询只支持 IPv4 的仪器（AAAA 由转发器按 NAT64 前缀合成）：

```bash
dig @127.0.0.1 -p 5300 AAAA host1.lab.example.com +short
# 64:ff9b::a0a:b   （= 64:ff9b::/96 内嵌 10.10.0.11）
```

更新合成所用的 NAT64 /96 前缀（立即生效，缓存命中与在途合成都用新前缀）：

```bash
curl -X PUT 127.0.0.1:8080/nat64 -H 'content-type: application/json' \
  -d '{"prefix": "2001:db8:64::/96"}'
```

让 A 对某个域名的 A 补查慢应答 3 秒（AAAA 应答不受影响）：

```bash
curl -X POST 127.0.0.1:8090/delay -H 'content-type: application/json' \
  -d '{"qnames": {"slow.lab.example.com.|A": 3.0}}'
```

把 `lab.example.com` 从 A 切到 B（立即生效，旧缓存驱逐、在途查询改投；
正在补查 A 的查询会丢弃旧基准、向 B 重查 AAAA）：

```bash
curl -X PUT 127.0.0.1:8080/rules -H 'content-type: application/json' -d '{
  "default_upstream": "upstream-a:5353",
  "rules": [{"suffix": "lab.example.com", "upstream": "upstream-b:5353"}]
}'
```

## 不依赖 Docker 的本地验证

```bash
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
.venv/bin/python tests/integration_test.py
```

## 目录结构

```
dns_forwarder/          转发服务（规则、缓存、在途注册表、UDP 服务、FastAPI、入口）
mock_upstream/          可配置/可延迟的模拟 DNS 上游（A/AAAA/NODATA/NXDOMAIN）+ 两份 zone
config/                 初始规则（compose 用容器别名，本地测试用 127.0.0.1）
tests/integration_test.py  端到端测试（11 组 104 项断言）
docker-compose.yml      forwarder + upstream-a + upstream-b
```
