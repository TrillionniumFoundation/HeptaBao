# 全量 HIA 重写缺项梳理：以本次完整交接证据为边界

## 当前结论

**Staged 两个公开查询方法已具备真实运行回归证据；全量重写仍未闭合。** 本文仅读取本任务的四份完整报告、独立本地复核结果与交接回执，没有扫描其他任务目录、启动或重试远端执行，也没有修改 pinned 工具链。

主任务最新确认：**永久 finish policy 模块已经实际 PASS：1 个 test、1,460 次完整对比、58.49 秒；本轮五个 fixtures 的未知操作码已经改为 12；新的公共 finish_restore 配对仍 pending。** 这三项是主任务提供的最新事实，本文没有越界扫描其他任务文件。永久 policy 模块的实际通过证据已经成立；公共配对成功回执和最终候选完整 CI 尚待取得，不能把不同层级的状态混写。此前公共 launch 的 launch_unknown 也不能被记为一次已成功完成的公共回归。

## 已有证据究竟闭合到哪里

| 维度 | 已证明的范围 | 证据中的明确边界 |
|---|---|---|
| 方法实现 | 原生产物含 staged_restore_replacement、staged_restore_commitments，公开操作码 9、10；策略和固定传输指令由 HIA 执行/编码，ELF 由 HIA 打包 | native build 明确 full_rewrite_complete=false、whole_durable_backend_replaced=false |
| Staged 真实回归 | 26 方法，444 对观测，888 条跟踪，456 次注入/延迟，27 对物理变更，2,088 次 fence 观测 | 绑定 native SHA `1fb2d16222113ea140d8f8ba0199d2b0ff568c7454127509f013c9d22d4c0738` |
| 保留行为真实回归 | journal 23、initialize 17、load 17、checkpoint 25、profile 16，共 98 方法，五模块 PASS | 同一 staged 产物；public_unknown_opcode=11；journal 未给逐方法 pair 行 |
| 新 finish policy 永久模块 | 主任务已确认实际 PASS：1 test、1,460 次完整对比、58.49 秒 | 这是新增的 policy 模块通过结果；新的公共 finish 配对仍 pending |
| 新 fixture 操作码约定 | 主任务已确认本轮五个 fixtures 的未知操作码已改为 12 | 源码变更已经完成；旧 unknown=11 的 98 方法运行报告仍属于旧 staged 产物 |
| 原始对照来源 | 原始 Rust binary SHA `ae8bb5e7105bb0ccc560afadbfe46ca73960a581615b8911492195055c73c97c`；五份 2,659 项输入身份映射一致；1,254 源文件、387 registry archive 校验记录、三项原始后端回归 | 是该次实际运行的原始对照绑定，不自动覆盖后续候选重建 |
| 容量与时限 | 六个 64 MiB 输入；staged 2,598 条有实测时长事件均低于 5 秒；HIA 最大 1.222438583150506 秒 | Retained 的部分模块没有逐事件实测时长；未为它们补造计时数据 |
| 结果发布 | 四完整报告的实际 Git blobs 已创建；两 JSON 完整 GitHub 正文读回通过 | 四个大归档尚未创建完整 Git blob；首归档仅有 1,440,000 字节本地前缀 |

原始对照明确列出的十个方法/观察入口是：initialize_empty、load、publish_checkpoint、restore_profile、staged_restore_replacement、staged_restore_commitments、append_journal、truncate_journal、read_artifact(JOURNAL_LEAF)、close。该清单未列 finish_restore。原报告对 native constructor 的自述还明确说，完整 backend 在这个 fragment 范围之外。

## 实际未闭合项

| ID | 类别 | 当前状态与依据 | 需要什么证据才能闭合 |
|---|---|---|---|
| R1 | finish_restore 的真实公共回归 | 永久 finish policy 模块已实际 PASS：1 test / 1,460 完整对比 / 58.49 秒；新公共配对仍 pending，本包没有公共成功完成报告 | 取得公共运行的最终身份、状态、完整原始 Rust/HIA 配对报告、实际退出码和明确源码/原生产物绑定。已经通过的 policy 模块保留为已完成证据，不误列为待运行；本文不发起任何重试 |
| R2 | 新候选产物上的保留行为 | 现有 26+98 方法绑定 staged native SHA `1fb2…0738`；五个新 fixtures 的 unknown 已改为 12，但旧 98 方法实际回归仍绑定 unknown=11 的旧产物 | 在同一个最终候选产物上取得完整已保留用例与 finish 用例的实际回归结果，并绑定精确原始对照、完整方法矩阵及新的操作码约定；操作码修改已完成，后续需确认真实新候选回归结果 |
| R3 | 整个 durable backend / restore 协议覆盖 | 报告的 whole_backend_replaced=false、whole_restore_protocol_replaced=false；native claims 同样明确未完成全重写 | 建立原目标要求的全部入口/状态迁移与 HIA 实现、实际回归、候选集成的逐项对应清单，把当前十个入口之外的范围逐项归属。未见完整清单前不能把这个片段升级为全量完成；本文不虚构未读源码的具体缺失函数名 |
| R4 | 候选版本绑定的完整 CI | 旧两运行报告/审计的 candidate_bound_CI=false、archive manifest 的 candidate_bound_CI_pending=true；旧审计的 permanent_candidate_wrappers_executed=false。最新已有永久 finish policy 模块实际 PASS，但尚未有最终候选完整 CI 的成功回执 | 把最终 Git commit、最终构建的全部应用与传递输入（本已完成 staged 产物记录 11 项应用输入）、pinned 编译器/工具链、实际原生产物 hash、已通过的永久 policy 模块及其余完整 CI 回执连成同一条可核对记录；收齐约定完整 CI 的真实通过结果 |
| R5 | 默认/生产入口切换 | production_server_activated=false；现有证据是限定范围的 native session artifact | 明确最终默认入口/生产路径选择 HIA 的实际集成证据，以及原目标要求的切换验收结果。Git 推送、候选编译或局部回归本身不证明生产入口已切换；本文没有执行生产切换 |
| R6 | 大归档进入远端证据树 | 四完整大归档的实际创建 SHA 仍为空；远端文件读取遇连接关闭，主任务要求暂停以核实公共 launch | 完成既有文件传输、逐片与全文件 SHA-256/Git SHA 校验、源版本核对；取得 create_blob 实际 SHA 并由主任务挂入目标 tree/commit。严禁把 partial 文件标成完整包 |

R1、R2 是公共运行与新候选回归闭合项，不能据此直接断言源码没有实现。**永久 finish policy 模块已通过，五个 fixtures 的 unknown=12 修改已完成**；这两项不再记为待做。R4 是候选完整 CI 项，R5 是入口集成/生产切换项，R6 是证据交付项。它们分别需要实际证据，不用“已写代码”“已推 GitHub”或某个阶段 PASS 互相代替。

## 四个待入远端的大归档

下表 Git SHA 均为**预期值**，本子任务尚未为这些完整归档取得 create_blob 成功回执。

| 归档 | 字节数 | 预期 Git blob | 当前交接状态 |
|---|---:|---|---|
| staged / staged-restore-evidence.tar.xz | 6,360,888 | ad0dbe42e66d83bc5cc6d97441efde4dd2dcfe93 | 仅前 32 片、1,440,000 字节本地已验证；余下待传 |
| staged / original-reference-runtime.tar.xz | 5,790,328 | 908399db1660c0913412288e7b763ee69c24b046 | 原文件 size/SHA/version 已读，完整内容待传 |
| prior profile / restore-profile-evidence.tar.xz | 5,236,492 | 4ec8054dd95c2261e95a8857ed7f51ea98f48a66 | 原文件 size/SHA/version 已读，完整内容待传 |
| prior profile / original-reference-runtime.tar.xz | 5,772,596 | 03cbaccdb24368735639bdfa892202db5f512cda | 原文件 size/SHA/version 已读，完整内容待传 |

已保存前缀的 SHA-256 是 `fc82e5ee2695e30d640f9122ef1b33f5f1a9586bc2dc5a1b593f75de06b32e00`，该值只标识前缀。完整归档的预期 SHA-256 和原文件版本见 `large-transfer-pending.json`。GitHub connector 不支持二进制正文读回，交付记录必须保留这个限制；已有的本地完整散列与实际 create_blob 返回 SHA 可分别核对，不能伪造一次不存在的二进制 GET 成功。

## 不把缺失证据扩大成新要求

原报告注明归档没有包含全部编译器/依赖二进制。因此，它不能被描述为完整离线编译器发行包。这个说明本身不自动增加“必须把所有编译器二进制打包”的新门槛；复现所需的输入获取、版本固定和身份核对应按既定候选 CI/复现要求完成。

本次 68 项本地复核、444 条 staged pair 和 665 条 retained pair 逐条检查证明了完整原报告的内部一致性与跨报告绑定。它没有重新执行目标程序，也没有替代 R1–R6 所要求的运行、集成、CI 或归档交付证据。

## 本地来源

- `verification.json.xz`：wire_operations、binding.native_build.claims、binding.original_reference.fresh_original_reference_identity.methods、paired_observations、raw_session_events。
- `retained-verification.json.xz`：exact_native_sha256、exact_original_sha256、public_unknown_opcode、modules、candidate_bound_CI。
- `independent-audit.json`：session_counts、source_and_build_input_manifest、whole_backend_replaced、whole_restore_protocol_replaced、permanent_candidate_wrappers_executed、production_server_activated。
- `archive-manifest.json`：candidate_bound_CI_pending、evidence、original_reference_runtime。
- `small-file-custody.json`、`local-independent-review.json`、`large-transfer-pending.json`、`review-github-blobs.json`：实际文件交接、逐条复核和 GitHub 对象/读回回执。
- 主任务最新消息：永久 finish policy 模块实际 PASS，1 test / 1,460 完整对比 / 58.49 秒；本轮五个 fixtures 未知操作码已改 12；新的公共 finish 配对仍 pending；继续暂停远端文件读取。
