# Staged restore：完整报告的本地独立复核

结论：四份完整原报告的 **68 项结构、身份绑定、计数与预算核对全部通过**。444 条 staged 配对记录与 665 条 retained 配对记录已逐条复核，逐条结果保存在 `local-independent-review.json`。本轮只解析和散列既有文件，没有执行被测程序、启动远端进程或重跑测试。

## 完整文件与 GitHub 对象

| 文件 | 字节数 | 已实际创建的 Git blob |
|---|---:|---|
| verification.json.xz | 453,036 | 256bc12fac88a820f76b05cc3417cfcd77daccc9 |
| retained-verification.json.xz | 355,200 | 090f5e10a62291c06e8156bd787f83abda6775bb |
| independent-audit.json | 1,868,932 | a397e77c2b9b237413520b04c864f3b4fef0c994 |
| archive-manifest.json | 673,087 | 881203fa87b906f51a123870924640a6d7d1af69 |

四文件的完整 SHA-256、Git blob SHA、逐片散列和本地读回均已核对；远端原文件前后 size、SHA-256、version token 一致。两份 JSON 的 GitHub 正文已完整读回，与已验证原始字节一致。GitHub connector 对二进制正文读回返回只接受 UTF-8 的限制，因此两份 XZ 文件只记录实际 create_blob 返回 SHA 与完整本地重算一致，没有把二进制远端正文读回记作通过。完整交接证明见 `small-file-custody.json`。

## Staged 26 方法

| 从原记录重新计数的项目 | 数量 |
|---|---:|
| 选定、请求及可用方法 | 26，集合完全一致 |
| 配对观测 | 444 |
| 调用跟踪记录 | 888，两个角色各 444 |
| 注入或延迟调用及相应 fault 记录 | 456 |
| 外部物理变更配对 | 27 |
| fence 观测 | 2,088 |
| 仅 framing 的配对 | 90 |
| 终止输出配对 | 15 |
| 实际关闭 stdout 的配对 | 3 |
| 证明没有终止后重试的跟踪记录 | 30 |

444 条记录的两个角色响应字典完全一致，完整文件系统比较标志均为真，partial 和 original_only 均为假。对含 before/after 的记录，两个角色的完整快照相等；27 条 method_did_not_change_filesystem=false 全部有明确 physical_mutations 记录。终止用例逐条校验了预期退出码、完整预期输出前缀、实际输出字节数与空 stderr。跟踪身份、每个角色的 fence 状态序列也逐条一致。

1,178 条包含 expected_status 的事件均与实际状态相同且 complete=true。报告中的非零协议状态属于明确的预期结果，不能直接等同于测试失败。

## 固定 5 秒预算

Staged 报告包含 2,580 条 whole_exchange_seconds 和另外 18 条 exchange_seconds，合计 **2,598 条有实际时长的事件**。它们的预算均为 5 秒，时长均小于 5 秒。最大值为 HIA **1.222438583150506 秒**、原始 Rust **0.32619110215455294 秒**。

六个最大输入的长度均为 67,108,864 字节，总输入 402,653,184 字节。由报告里的完整 240 字节 commitment body 重建了 256 字节 HJR1 响应，两个角色的 SHA-256 均为 `c843e29a3021ee9f4d2df1b968f9cf97bcc65031afc7e646e810cb186ecb78ba`，与原报告和独立审计一致。本轮没有重新读取 384 MiB 原始 fixture 内容，因此不另行宣称六个 component digest 已从原始内容再计算一次。

## Retained 98 方法

| 模块 | 方法 | 配对记录 | 跟踪记录 | 有实测时长的事件 | 实测最大秒数 |
|---|---:|---:|---:|---:|---:|
| journal | 23 | 0 | 24 | 0 | 未逐事件记录 |
| initialize | 17 | 154 | 208 | 0 | 未逐事件记录 |
| load | 17 | 121 | 204 | 0 | 未逐事件记录 |
| checkpoint | 25 | 295 | 572 | 600 | 0.802041320130229 |
| profile | 16 | 95 | 190 | 222 | 0.0038137286901474 |
| 总计 | 98 | 665 | 1,198 | 822 | — |

五个模块均报告 PASS，实际方法数、预期方法数和无重复的方法列表长度完全一致，errors/failures/skips 均为空。journal 的 23 个方法只有模块完成证据，本轮没有将它们伪造为 23 条 pair。initialize/journal 没有逐事件时长，load 有 262 条 5 秒预算记录但没有实际时长字段；数值上的逐事件 <5 秒核对仅适用于实际记录时长的事件。

Profile 中 39 条原始响应不同，原因是各自持有目录的物理身份不同。复核了每个角色的 body 逐字节等于其记录的 device/inode，再核对 normalized_response_equal；未把它们记为原始字节相同。Checkpoint 中一条实际 stdout 关闭用例明确不宣称成功响应，两个角色均按预期以 74 退出，终止结果和完整文件系统一致。

## 原始实现和产物绑定

Staged 前后、retained 前后及独立审计共五份 **2,659 项**源与编译输入身份映射完全相同。原始源码数为 1,254；387 条 registry archive SHA-256 都与其记录的 lockfile checksum 相同。新鲜原始运行回执为 PASS、returncode=0、三项原始后端回归通过，原始后端未修改；生产者身份 SHA 与审计记录相同。

- 原始 Rust binary SHA-256：`ae8bb5e7105bb0ccc560afadbfe46ca73960a581615b8911492195055c73c97c`。
- HIA native binary SHA-256：`1fb2d16222113ea140d8f8ba0199d2b0ff568c7454127509f013c9d22d4c0738`。
- 31 项 native 构建产物身份与入场绑定逐项相同。
- 压缩报告与 archive manifest、解压报告与 independent audit 的 bytes/SHA-256 均一致。
- 888 条 staged 和 1,198 条 retained 跟踪记录均有精确路径、bytes、SHA-256 对应的 archive manifest entry。
- Manifest 包含 3,415 个证据条目和 10 个原始运行时条目。本轮核对了清单内容，没有将尚未完成传输的 tar.xz 当作已完整本地重哈希。

## 仍开放的交付边界

四份大归档的交接仍为 **transfer pending / connection failure**。首份归档只有 32 片、1,440,000 字节前缀已验证并落到 `/dev/shm/heptabao-3e83c36015e7-staged-restore-evidence.tar.xz`，它不是完整归档，也没有创建完整归档 Git blob。远端读取按主任务指示暂停，待公共配对 launch 完成后续传。

原报告的 candidate_bound_CI=false、whole_backend_replaced=false、whole_restore_protocol_replaced=false 与生产服务未激活边界保持不变。这份本地复核不把阶段完成证据升级为整库重写完成或候选完整 CI 通过。

机器复核文件 `local-independent-review.json`：404,031 字节，SHA-256 `c41bb6522e03c90043812e4710281655755974b743cc0aa4598bd646763cea7d`，Git blob SHA `22abeed52db6f8c4070b49a8fe506aa142824627`。该 SHA 由本地原文件计算；实际创建回执单独记录，不能仅凭这一预期值认定上传成功。
