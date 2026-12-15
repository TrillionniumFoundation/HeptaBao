# HeptaBao 重写剩余范围：只读源映射

## 审计边界

本次以已推送提交 `12c319ef958a68a07e8255c5f76cd09aee5eb14c`、
完整 Git 树 `2ae063fbfc209d6776f7f9b5d87279f9de38415a` 为固定基线。
递归树完整，未截断。源对象标识集中在 `source-map.json`。

这是一份源代码、公开接口和生产调用链审计。没有执行运行时测试，没有修改
产品源码、分支或门槛。最终批量 SHA 策略和实际 staged 会话的完成结果由根代理
独立审核、归档和合入；本文不把它们自动记为新候选完整 CI 通过。

沿用已有完整 inventory 的分母：53 个 workspace crate，1,199 个 Rust 文件，
711,961 行（含测试），12 个主服务器生产依赖 crate，0 个整 crate 退役。
本次没有重新扫描所有 Rust 文件，因此这不是新的全仓行数重算结果。

## 主要结论

最小且直接推进产品能力的下一块是 **`finish_restore`**，接着做依赖它的
**`publish_restore`**。两者位于已有的物理 `FileBackend` 边界，能复用
已实现的目录所有者、文件读取、完整字节比较、临时文件写入和目录同步，
不需要先把整个 HTTP/TLS 或 AEAD 系统迁完。

完成这两个方法仍不足以退休 `heptabao-durable-service`。同一个
`DurableBackend` trait 还有 15 个不可变对象/借用方法没有登记 HIA 替代，
而加密编解码、恢复协调、请求账本以及真正的服务器调用方仍然是 Rust。

## 28 个 DurableBackend 方法的逐项边界

原始 trait 位于 `crates/heptabao-durable-service/src/backend.rs`，
Git blob `93524a2ea376b1b4c393193c4a43cbd04090ae32`。

| 方法 | 当前 standalone 边界 |
| --- | --- |
| `append_journal` | HJQ1 op 1 |
| `truncate_journal` | HJQ1 op 2 |
| `close` | HJQ1 op 4；真实进程释放持有的资源 |
| `initialize_empty` | HJQ1 op 5 |
| `load` | HJQ1 op 6 |
| `publish_checkpoint` | HJQ1 op 7 |
| `restore_profile` | HJQ1 op 8 |
| `staged_restore_replacement` | HJQ1 op 9；当前基线已有第二策略镜像实现，最终性能版本另行合入 |
| `staged_restore_commitments` | HJQ1 op 10；当前基线已有第二策略镜像实现，最终性能版本另行合入 |
| `verify` | 目录验证已作为内部步骤存在；没有独立公开 wire 方法 |
| `verify_live_ownership` | FileBackend 原始默认实现调用 verify；没有独立公开 wire 方法，也没有远程会话后端替代 |
| `finish_restore` | 未实现为登记的 HIA 公开方法 |
| `publish_restore` | 未实现为登记的 HIA 公开方法 |
| `immutable_file_read_backend` | 未有登记的 HIA 借用接口替代 |
| `immutable_blob_profile` | 未有登记的 HIA 方法替代 |
| `stage_immutable_ciphertext` | 同上 |
| `stage_immutable_ciphertext_checked` | 同上 |
| `stage_immutable_ciphertext_batch_checked` | 同上 |
| `stage_new_immutable_ciphertext_batch_checked` | 同上 |
| `stage_immutable_ciphertext_batch_with_io_gate` | 同上 |
| `pin_immutable_ciphertext` | 同上 |
| `reuse_immutable_ciphertext_checked` | 同上 |
| `reuse_immutable_ciphertext_batch_checked` | 同上 |
| `prepare_immutable_retirement` | 同上 |
| `retire_prepared_immutable_ciphertexts` | 同上 |
| `confirm_immutable_retirement_absent` | 同上 |
| `prepare_immutable_reconciliation` | 同上 |
| `finish_prepared_immutable_reconciliation` | 同上 |

因此，公开方法数量上的当前准确描述是：9 个 trait 方法有 standalone
wire 实现，2 个所有者验证方法仅有内部验证语义，2 个恢复发布方法及 15 个
不可变对象方法仍待替代。**这不是完成百分比，也不代表前 9 个方法在每个
后续候选上都已重新通过完整资格门槛。**

`open` 和 `create_new` 是 trait 之外的 FileBackend 构造器，已有 native
构造入口；`new` 是 Rust 的 `open` 兼容别名。op 3 对应私有
`read_artifact(JOURNAL_LEAF)` 帮助函数，不能额外计为一个 trait 方法。
完整不可变对象边界包括实物 pin/lease、回调与借用、退休计划所有权和同步见证，
不能只用一个整数状态或普通 byte-copy 接口代替。

## 下一块：finish_restore 的必须保持的行为

原始实现为
`crates/heptabao-durable-service/src/backend/restore.rs::finish_file_restore`，
Git blob `927d5600a56a45a08118591d377af4f21481fd07`。
公开 trait 方法仅委托到这个实现。

1. 首先验证 replacement 的三个长度，再验证持有的根目录。
2. intent 缺少 `HBR1` 前缀、超过 8,192 字节或不等于活动 `state.hbs`，
   返回 `StaleWriter`。短路顺序是原始方法语义的一部分：前缀或长度不合格
   时不读取 `state.hbs`；根验证却已经发生。新增 framer 不能提前把这些
   场景统一改成其它错误。
3. 发布顺序严格为 `ledger.hbl`、`journal.hbj`、`state.hbs`。
   intent marker 一直留在活动 snapshot 位置，直到最后一次替换。
4. 每个叶子都经过原始 `commit_restore_leaf` 顺序：
   根验证、`write_temp`、再次根验证、rename、目录同步。
5. `write_temp` 删除同名残留临时叶子后，以 CreateNew 创建、完整写入并
   同步文件；写入或文件同步失败只尽力删除当前临时叶子，然后返回 `Io`。
6. `commit_restore_leaf` 的 rename 失败在第一次发布也返回
   `OutcomeUnknown`；目录同步失败同样如此。不能直接套用 checkpoint
   中“第一次 rename 失败返回 Io、后续才 OutcomeUnknown”的分支。
   第二次根验证、rename 或目录同步失败也不能额外执行原始代码没有的清理。
7. 三个活动叶子发布成功后，依次尽力删除全部六个 old/new staging 叶子，
   再尽力同步目录。这里的删除和同步错误被忽略，最终仍返回成功。
8. 原始 artifact 容量保持每个 64 MiB；保持既定的整体 exchange、模块和
   workflow 时间预算。新方法必须保留方法错误后的所有者与 writer fence。
   不得把物理 publication 成功写成“认证恢复已完成”；认证由更高层负责。

这一块可以按现有分工并行：策略实现精确错误/副作用顺序，transport 接入
同一个持久目录所有者，session 使用未改写的 Rust 公共方法作对照。已有
检查点和 staged-read 的 fixture 可复用，新的验收重点是三个发布边界、
marker 留存、清理失败仍成功、最大输入、错误后的后续调用与 fence 生命周期。
不需要新增与实现逐行镜像的测试。

## 接续块：publish_restore

相同 restore.rs 的 `publish_file_restore` 是后续组合点：

- `FileBackend::publish_restore(..., None)` 先返回 `Unsupported`；
  有 intent 时才进入 expected/replacement 验证。
- 无效 intent 在此返回 `Corrupt`，与 finish 的 `StaleWriter` 不同。
- 首次完整读当前 bundle 后比较 expected，并拒绝已有 `HBR1` 的 expected snapshot。
- 依次发布三个 OLD 和三个 NEW staging 叶子；这六次同步完成不授予恢复权威。
- 再次完整读取并比较当前 bundle，保持 compare-and-publish 语义。
- 发布 intent 到活动 snapshot，之后调用 finish。一次成功 restore 共经过
  六次 staging、一次 marker、三次活动替换，即十个实际发布/同步边界。

原有 `restore_transaction/tests.rs`（blob
`5b5d5aa8517fa848c749a4f09e0c95ca3ae98f8a`）已经定义十个边界的旧/新状态规则、
恢复自身在三个边界再次中断的规则、错误目录身份、损坏 intent/staging、
语义无效 replacement 和 checkpoint-only 后端拒绝等预期。
这些是下一阶段应保留的真实原始回归，不应改成只检查最终三个文件存在。

## 更高层仍需迁移的真实调用链

| 层 | 真实来源与连接 | 剩余职责 |
| --- | --- | --- |
| 生产入口 | `server/src/main.rs::run` → `http::serve` / `serve_with_ha` | 配置、HTTP/TLS listener、时钟、线程/锁和实际请求路由 |
| HTTP owner | `http.rs::serve_inner` 创建 `Arc<Mutex<Service>>`，绑定 TcpListener，使用 rustls | 真实连接/响应及服务调度 |
| Service | `service.rs` 的 `durable: Option<DurableService<AeadBarrier>>` | 真实 auth/engine 状态、AEAD、post-commit 行为与响应释放 |
| 物理存储选择 | Service unseal：PostgreSQL 走 `PostgresDurableBackend::open` + `reopen_with_backend`；文件走 `DurableService::reopen` | 独立的数据库后端和会话所有权不会被文件 HIA port 自动覆盖 |
| 加密 durable service | `durable-service/src/lib.rs::reopen_with_backend` | 识别 HBR1 或解码 snapshot/journal/ledger，重建账本并恢复不完整尾部 |
| 恢复协调 | `restore_transaction.rs::reopen_pending` | barrier 认证、目录身份、六个 commitments、旧/新活动前缀、incoming backup 解码与新权威检查，然后才调用 finish |
| 恢复入口 | `prepared_restore.rs::restore_prepared` | 计划实例/frontier、回滚许可、seal_intent、unresolved fence、publish_restore、内存状态和 replay epoch 接续 |

当前 Cargo 默认启用的 `native-v6-storage` / `native-v6-ha` 仍是 Rust feature
实现，名称中的 native 不能视为已接入 HIA。
`main.rs`、`http.rs` 和 `service.rs` 中没有发现 HIA、HJQ1 或
`journal_restore_session` 调用；生产入口仍直接构造 Rust Service / DurableService。

即使所有 FileBackend 公开方法都迁完，以下 durable-service 公开功能仍须有
真正的 HIA caller：put/delete 与 replay epoch，get/list，reconcile，
retire_replay_epoch，capacity/preflight，compact，备份导入导出，
prepare_restore/restore_prepared，immutable publication/reconciliation/retirement，
以及 AEAD 编解码与 secret Drop/清除。这与独立模型 `heptabao-service-core`
不是同一个 owner。

## 产品逻辑、开发工具和原生产实现

- `.hepta` policy/image 负责此次物理方法的状态机、字节比较、hash framing
  和错误选择；原生 transport encoder 产生执行系统调用的独立 ELF。
- Python generator、builder、Core/reference runner、Rust differential oracle、
  独立汇编/decoder fixture 属于开发、构建和验证依赖。它们的存在不是
  “standalone ELF 运行时仍在调用 Python/Rust”的证据。
- `crates/heptabao-server` 及其真实依赖、Rust Barrier/crypto/provider、
  POSTGRES/HA 和现有客户端仍属于尚待重写的产品实现。
- 所有登记 executable 的 `production_service` 仍为 false。
  `rewrite_complete` 和 `production_entrypoint_migrated` 应继续为 false。

## 建议的文档修订

建议更新 `hia/tools/inventory.py` 的 durability 原因和
`hia/MIGRATION_GATES.md` 中两项过时的范围描述，使其明确区分已实现的
物理方法、尚未实现的发布/不可变对象方法和真实生产调用。
随附 `scope-wording.patch` 只建议文字更新，不修改任何代码或 qualification 状态。

另一个需整理的文档矛盾：MIGRATION_GATES 的 Compiler 段仍把 `29ce89e`
称为当前 pin，而当前 project.json 使用 `a4b61a87`，文档末尾也已说明 a4。
应把 29ce89e 与相应 cold/CI 收据标为历史观察，继续保留原始结果，
不要把历史通过转移给新候选。
