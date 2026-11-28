# AGY Native Relay 改动审查记录

- **审查范围**：`2ac491a`（*Relay native Antigravity inference through v5*）与 `6c8bfc0`（*Document AGY relay and remote MITM setup*）
- **基线验证**：`npm test`（47/47 通过）

---

## 问题 1（严重 / 必现 Bug）：`ChunkRequestStore.purgeExpired()` 会在 15 分钟后删除整个 `agy/` 快照目录，导致后续 AGY 请求持续 409

### 相关代码
- `src/relay.js:573-581`
- `src/relay.js:711-714`、`src/relay.js:802-812`
- `src/chunk-store.js:26-43`、`src/chunk-store.js:244-257`
- `mitmproxy/addon.py:1169-1185`

### 根因分析
1. 服务端把 AGY 快照存在 `join(config.relayStorageDir, "agy")`（实际落盘路径为 `<relayStorageDir>/agy/snapshots/<snapshotId>/`），与 `ChunkRequestStore` 共用同一个 `config.relayStorageDir` 作为根目录。
2. 每次 `/relay/v5/request/init` 写入新请求时，`ChunkRequestStore.createRequest()` 会调用 `purgeExpired()` 遍历 `config.relayStorageDir` 下的所有一级子目录，但只跳过了 `snapshots`：
   ```js
   if (!entry.isDirectory() || entry.name === "snapshots") {
     continue;
   }
   ```
   **没有跳过 `agy` 目录**。
3. 在 Linux 文件系统上，往 `agy/snapshots/` 写入或删除快照只会更新 `agy/snapshots` 的 `mtime`，不会更新父目录 `agy` 的 `mtime`。因此，从 `agy` 目录首次创建起经过 `RELAY_REQUEST_TTL_MS`（默认 15 分钟）后，**下一次任意请求（Codex 或 AGY）的 `/init` 都会执行 `rm("<relayStorageDir>/agy", { recursive: true, force: true })`**，直接清空所有 AGY 快照（包括刚刚写入的快照）。
4. 更致命的是，`agySnapshots.index` 缓存在内存中，不会感知目录已被外部删除：
   - 客户端下一次 AGY 请求带 `baseSnapshotId` 调 `/init`，`hasSnapshot()` 查内存索引仍返回 `true`（返回 `202`）；
   - 客户端完成所有分片上传后发 `/complete`，服务端 `getSnapshot()` 读盘报 `ENOENT`，返回 `409 base_snapshot_unavailable`；
   - 客户端只在 `/init` 阶段由 `upload_with_rebase()` 捕获 409 并自动丢弃本地 base 重试；`/complete` 是 mitmproxy 重写后的原始流，返回 409 不会触发 rebase，也不会清理 `self.snapshots`；
   - 结果 409 会直接透传给 AGY CLI，且客户端继续持有已失效的本地快照，**之后每一轮 AGY 请求都会持续 409**，直到重启 `codex-mitm` 或 OAuth token 刷新（触发新的 `target_key`）。

### 最小复现脚本
```bash
node --input-type=module -e '
import { mkdtemp, readdir, rm, stat } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { ChunkRequestStore, RelaySnapshotStore } from "./src/chunk-store.js";

const dir = await mkdtemp(join(tmpdir(), "repro-agy-"));
try {
  const reqStore = new ChunkRequestStore(dir, 50);
  const agySnap = new RelaySnapshotStore(join(dir, "agy"), 60000);
  await agySnap.createSnapshot({ snapshotId: "snap_1", createdAt: Date.now(), conversationKey: "" }, Buffer.from("hello"));
  await new Promise(r => setTimeout(r, 80));
  await agySnap.createSnapshot({ snapshotId: "snap_2", createdAt: Date.now(), conversationKey: "" }, Buffer.from("hello2"));
  console.log("agy mtime age ms:", Date.now() - (await stat(join(dir, "agy"))).mtimeMs);
  await reqStore.createRequest({ requestId: "req_1", chunkCount: 1 });
  console.log("dir entries after init:", await readdir(dir));
  console.log("hasSnapshot(snap_2):", await agySnap.hasSnapshot("snap_2"));
  await agySnap.getSnapshot("snap_2"); // throws ENOENT
} finally {
  await rm(dir, { recursive: true, force: true });
}
'
```

### 修复建议
1. 在 `ChunkRequestStore.purgeExpired()` 中排除 `agy`（更好的做法是支持传入保留目录名单，例如 `reservedDirs = ["snapshots", "agy"]`，或将请求分片目录单独放到子目录中）。
2. 在 `RelaySnapshotStore.getSnapshot()` 捕获到 `ENOENT` 时同步执行 `this.index?.delete(snapshotId)`，避免磁盘文件缺失后内存索引永久失步。
3. 在 `test/relay.test.js` 中增加回归测试：设置极短 `relayRequestTtlMs`，等待超过 TTL 后发起新 `init`，验证 AGY 快照目录和已有快照仍然完好可用。

---

## 问题 2（高风险 / 安全隐私）：默认开启 `CHUNK_RELAY_CONSOLE_LOG=true` 时，AGY 走代理会把 Google OAuth 凭据明文打印到容器日志

### 相关代码
- `mitmproxy/addon.py:176`
- `mitmproxy/addon.py:419-466`
- `mitmproxy/addon.py:500-507`
- `mitmproxy/addon.py:1250-1251`、`mitmproxy/addon.py:1553`
- `client/codex-relay.env.example:51`
- `README.md:226-235`

### 根因分析
1. `CHUNK_RELAY_CONSOLE_LOG` 在代码默认值和 `client/codex-relay.env.example` 中均为 `true`。
2. `request()` 中的 `_print_http_request_details(flow)` 与 `response()` 中的 `_print_http_details(flow)` **没有经过 `should_record_flow(flow)` 过滤**，而是把所有经过 mitmproxy 的 HTTP 请求体和响应体完整打印到 stdout（`docker logs codex-mitm`）。
3. 现有脱敏逻辑 `_sanitize_header_value()` 只处理 HTTP Header，不处理 Body。
4. 之前仅跑 Codex（api-key 模式）时流量仅指向 `codex.liahuas.top`；但现在 `README.md` 指导用户以 `HTTPS_PROXY=http://127.0.0.1:15334` 运行 AGY（包含首次交互式登录与运行期 OAuth 刷新）。当 AGY 请求 `oauth2.googleapis.com/token` 等接口换取或刷新 token 时，请求体与响应体里的 `access_token`、`refresh_token`、`id_token`、`client_secret` 等敏感信息会**明文输出到 Docker 日志**。

### 修复建议
1. `_print_http_request_details()` 与 `_print_http_details()` 仅打印 `should_record_flow(flow)`（或命中 AGY 推理请求）的流量，对所有透传的第三方流量（尤其是 OAuth 登录/刷新端点）不打印 body。
2. 顺带确认 `client/codex-relay.env.example` 是否还需要默认打开 `CHUNK_RELAY_CONSOLE_LOG=true`。

---

## 问题 3（中等 / 性能与内存退化）：AGY 快照 `conversation_key` 恒为空，客户端会堆积无效快照并挤掉 Codex 会话 base，服务端单会话限制也失效

### 相关代码
- `mitmproxy/addon.py:747-790`
- `mitmproxy/addon.py:1187-1191`
- `src/relay.js:868`
- `src/chunk-store.js:195-206`

### 根因分析
1. **客户端**：
   - AGY 请求在 `relay_http_flow()` 中设 `body_obj = None`，导致 `conversation_key = ""`。
   - `remember_snapshot()` 用 `key = snapshot.get("conversation_key") or snapshot["snapshot_id"]` 做去重。因为每轮 `snapshot_id` 唯一，AGY 每多一轮对话都会往 `self.snapshots` 追加一份完整请求体，**永远不会覆盖旧轮**。
   - 然而 `select_base_snapshot()` 在 `conversation_key == ""` 时永远只返回 `candidates[-1]`，旧轮快照完全是死数据。
   - `self.snapshots` 与 Codex 共用容量上限（默认 `32` 条 / `256 MB`）。一次 30+ 步工具调用的 AGY 任务就会把同机共用 `codex-mitm` 的所有 Codex 会话快照全部挤出内存，同时白占大量 RAM。
2. **服务端**：
   - `src/relay.js:868` 给 AGY 快照写入 `conversationKey: ""`。
   - `RelaySnapshotStore.prune()`（`src/chunk-store.js:198`）同样用 `entry.conversationKey || entry.snapshotId` 分组，导致 `RELAY_KEEP_PER_CONVERSATION`（默认 `5`）对 AGY 完全不生效，快照会一直堆积直到触达 `RELAY_MAX_SNAPSHOTS`（500）或 `RELAY_MAX_SNAPSHOT_BYTES`（2 GB）。

### 修复建议
- 客户端：在 `remember_snapshot()` 中，当 `conversation_key` 为空时可按 `target_key`（对于 AGY 即包含 `account_scope`）去重，每个 `target_key` 仅保留最新 1 份，与 `select_base_snapshot()` 的实际使用行为一致（或从 AGY 请求体中提取真实会话 ID）。
- 服务端：为 AGY 快照分配固定或按会话提取的 `conversationKey`（例如若无法提取会话 ID，至少用固定分组键让 `keepPerConversation` 生效，或根据并发需求单独控制保留数量）。

---

## 问题 4（中等 / 企业网关兼容性风险）：开启 AGY 后移除了 `--ssl-insecure` 并强制校验 TLS，与“会拆 TLS 的公司网关”存在部署冲突

### 相关代码
- `mitmproxy/run.sh:15-20`
- `mitmproxy/addon.py:163-165`
- `client/docker-compose.yml`
- `README.md:13`、`README.md:204-232`

### 根因分析
1. `README.md:13` 指出本项目的典型客户端环境是“公司网关限制出站请求体大小、**并且会拆 TLS**”。
2. 新改动在 `CHUNK_RELAY_AGY_NATIVE_ENABLED=true` 时：
   - `addon.py` 强制要求 `CHUNK_RELAY_SSL_VERIFY=true`（约束 `httpx` 的 `/init`、`/chunks`）；
   - `run.sh` 用 `set -- --set connection_strategy=lazy` 直接覆盖了原来的 `set -- --ssl-insecure`（使 `mitmdump` 对 `/complete` 和透传到 Google 的流量都开启严格证书校验）。
3. 强制校验证书对于保护 Google OAuth bearer 是正确的安全策略，但 `codex-mitm` 容器基于 `python:3.12-slim-bookworm`，内置只有公开根证书。如果公司网关确实对出站 HTTPS 拆 TLS，而 `client/docker-compose.yml` 与 `README.md` 均未提供将公司根 CA 挂载并信任到容器内（如 `SSL_CERT_FILE` / `ssl_verify_upstream_trusted_ca`）的步骤，启用 AGY 后容器发往 relay 和 Google 的连接会直接 TLS 校验失败（同时连带影响同容器里的 Codex）。

### 修复建议
- 在 `README.md` 和 `client/docker-compose.yml`（或示例注释）中明确说明：若公司网关会拆 TLS，需将企业根 CA 挂载进 `codex-mitm` 容器并配置 `SSL_CERT_FILE` / `mitmdump --set ssl_verify_upstream_trusted_ca=...`（或在容器构建/启动时更新系统 CA 信任库）。

---

## 问题 5（轻微 / 细节与文档完整性）

1. **日志字节数不准确（`src/relay.js:880`）**
   - `relay_snapshot_created` 日志里的 `bytes` 打印的是 `requestBody.length`（包含 AGY prelude），而不是实际存盘的 `snapshotBody.length`（`candidate.bodySize`）。
2. **`/healthz` 未包含 AGY 快照统计（`src/relay.js:988`）**
   - `snapshotStats()` 只返回了 Codex 的 `snapshotStore.stats()`，开启 AGY 后从 `/healthz` 看不到 `agySnapshots` 的数量与磁盘占用。
3. **AGY 未解码请求体 `content-encoding`（`mitmproxy/addon.py:1188`）**
   - AGY 分支直接取 `flow.request.raw_content`。当前若 AGY 发送未压缩 JSON 没问题；但如果后续 AGY 客户端对请求体启用 gzip/zstd 压缩，压缩后的原始字节之间无法命中 zstd 字典增量，会自动退回 plain 压缩（功能不受影响，但增量压缩收益会丧失）。
4. **文档配置总表未同步（`README.md:68-82`、`README.md:175-186`）**
   - 服务端配置表缺少 `RELAY_AGY_NATIVE_ENABLED`、`RELAY_UPSTREAM_SSL_VERIFY`；客户端配置表缺少 `CHUNK_RELAY_AGY_NATIVE_ENABLED`、`CHUNK_RELAY_SSL_VERIFY`。
