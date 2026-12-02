# 22 · 仓库文本完整性与 GitHub 远程工作纪律

> 建立日期：2026-11-30　状态：**生效中（硬性约束）**
> 触发事件：2026-11-30 发现仓库中 52 个受版本控制的文件在 GitHub 上是**不可读的密文**。

## 1. 历史事件事实（根因与修复记录保留）

| 项 | 事实 |
| --- | --- |
| 宿主环境 | Windows 10，装有企业文档透明加密客户端 Esafenet「Cobra DocGuard」（`C:\Program Files\EsafeNet\Cobra DocGuard Client`，驱动 `defaultesafenet.sys`） |
| 现象 | 经宿主**写工具**落在 NTFS 上的文档类文件（`.md` `.txt` `.csv` `.html` `.json` `.py` 等）落盘即为**密文容器**：文件头后紧跟 NUL 字节，整文件不是合法 UTF-8 |
| 传播路径 | 密文文件被 `git add` 后原样提交，**GitHub 上的仓库内容即为密文**，任何人 clone 都读不到 |
| 影响范围 | 本仓库 248 个受控文件中 **52 个为密文**：教学文档（3 篇讲义 + RCA）、`src/NetParse-Ops-Lab-v0.3.0|v0.3.1` 快照内的全部文档与 `web/index.html`、`work/NetParse-Ops-Lab` 内的同类文件、`tools/i18n` 术语 CSV、research 文本提取件 |
| 修复结果 | 明文来源还原（版本 ZIP 成员、纯文本源、合并教材源），**WSL 工作树复检 0 密文**，并由 `scripts/check_encrypted_artifacts.py` 纳入 CI 强制守卫 |

> 教训：**密文是"提交上去才可见"的问题**。在 Windows 工作目录里测试全绿、文件也能正常打开，只有把字节单独拿出来看才会发现它根本不是文本。

## 2. 历史根因

企业透明加密按**写入路径**生效，而不是按文件语义生效：

| 写入路径 | 落盘结果 | 实测 |
| --- | --- | --- |
| 宿主写工具（文档写入） | **密文容器** | 本仓库 52 个文件因此变成密文 |
| Python 写文件 | 明文 | `make_docs.py` 生成的 docs/01–08 始终可读 |
| `git checkout` / `git pull` | 明文 | Windows 副本 `reset --hard` 后 0 密文 |
| WSL ext4（任何写入） | 明文 | 本轮全部改动 |

因此"同一份内容在不同路径下产物不同"，**在 Windows 上做的任何校验都不足以证明仓库是明文**——必须做字节级检查（见 §4 的守卫口径），而且**不能用"能打开、能预览"当作明文证据**。

## 3. 当前有效纪律：GitHub 原生远程工作流（2026-12-02 更新）

用户已明确要求当前研发会话**不使用 WSL**。为避免经企业加密层写入本地文件，当前执行路径改为 GitHub 原生远程修改：GitHub Contents/Git Data API 在 GitHub 服务端创建 blob/tree/commit；本会话不在 Windows NTFS 或其他本地挂载目录生成仓库文本，也不关闭、卸载或绕过企业透明加密。

| 编号 | 纪律 | 执行方式 |
| --- | --- | --- |
| **D1** | 不在受透明加密影响的 Windows NTFS 工作区写仓库文本 | 远程编辑直接写入 GitHub 仓库对象；本地 NTFS 副本只读 |
| **D2** | 所有代码变更先进入独立分支 | 使用 GitHub API 从已核验的 main SHA 创建短期分支；不得直接修改 main |
| **D3** | 通过 PR 执行代码集成 | 每个代码增量提交 PR，先检查 diff、测试和 Actions，再决定合并 |
| **D4** | Project Integrity 明文守卫是硬门禁 | PR 的 `.github/workflows/project-integrity.yml` 必须通过 JSON 校验与 `scripts/check_encrypted_artifacts.py`；未通过禁止合并 |
| **D5** | Parser CI 与资源基准是产品门禁 | Python 3.10–3.13、Node JS syntax、TShark Golden、同 SHA 10/100 MiB benchmark 均需读取真实运行结果；TShark 不可用要明确记为 unavailable |
| **D6** | 提交和合并后必须远程回读 | 核对 branch head、PR diff、merge commit、关键文件内容与 Actions run；未回读的变更不算 SYNCED |
| **D7** | WSL 不再是当前远程研发的前置条件 | 用户明确要求不使用 WSL 时，采用 GitHub API 工作流；如将来改成本地工作树，应重新检查写入路径与明文安全，不能在 NTFS 上试写验证 |

GitHub API 远程写入与直接改 main 不同：本项目仍采用短分支 + PR。远程 API 写入并不自动证明文本安全，因此 Project Integrity/plaintext guard 必须在每个 PR 中实际运行并通过。

## 4. 明文守卫的判定口径

`scripts/check_encrypted_artifacts.py` 对每个受版本控制的文件判定：

1. 文档类扩展名（`.md` `.txt` `.json` `.yml` `.yaml` `.csv` `.py` `.html` `.js` `.css` `.ps1` `.sh` `.ini` `.cfg` `.toml` `.xml`）：
   - 文件中**出现 NUL 字节** → 判定密文；
   - **UTF-8 解码失败** → 判定密文。
2. 任意扩展名：文件头出现 DLP 容器标识 → 判定密文。
3. 二进制制品（`.pcap` `.pcapng` `.zip` `.png` `.jpg` `.pdf` `.docx` `.xlsx`）按第 2 条检查，**不**按"能否解码为 UTF-8"判定。

判定口径只针对**文档类文本文件**；二进制制品的"可读性"由各自的 SHA-256 与解压自测保证。

## 5. 恢复历史密文的可用来源（按优先级）

1. **版本发布包成员**：`releases/*.zip` 内的同名文件为明文（ZIP 由 Python 写出，未被加密层接管）。
2. **纯文本源文件**：以 `.txt` 保存的母本（如教材合并稿、评审稿、文本提取件）。
3. **可再生文件**：如 `tools/i18n/netparse_双语术语表.csv` 由 `netparse_i18n_双语术语库.py` 导出，以 `.py` 为唯一真源。
4. **宿主读取通道**：宿主读工具能拿到明文，可用于人工核对，**不作为批量手段**（会经过对话上下文，成本高且易失真）。

## 6. 例外与边界

- **真实抓包与客户数据**按 `docs/16_安全与语料隐私治理.md` 管理，与明文纪律无关；PCAP/PDF/图片等二进制制品不要求"UTF-8 可读"。
- 本纪律**只针对仓库内容**，不改变企业加密策略本身，也不试图绕过或关闭加密客户端。
- GitHub 远程 API 是当前允许的写入路径，但仍必须通过 D4/D5。
- 若未来出现新的本地写入路径（IDE、脚本、同步盘等），不得默认安全；先验证写入路径，再运行明文守卫。

## 7. 关联

- 约定条目：`docs/03_工作方法与工程约定.md` §10
- 会话启动：`docs/15_新会话启动指令.md`
- GitHub 远程分支/PR 工作流：`docs/13_研发工作流与每次会话 GitHub 同步协议.md`
- 守卫脚本：`scripts/check_encrypted_artifacts.py`
- 守卫接入：`.github/workflows/project-integrity.yml`

## 8. 密文容器结构与还原校验方法（可复现）

DocGuard 容器有固定头部（前 8 字节为魔数 `e0 a8 91 e7 d8 f2 05 ac`），其后包含**原始明文长度**字段：

```
偏移 0x00  e0 a8 91 e7 d8 f2 05 ac   魔数
偏移 0x08  00 02                    版本/标志
偏移 0x0c  00 10                    块大小标识（4096）
偏移 0x0e  <2 字节大端>             原始明文长度
其后      加密载荷 [+ 4096 字节对齐补零]
```

实测样本：

| 文件 | 容器长度 | header 中的明文长度 | 还原文件长度 | 一致 |
| --- | --- | --- | --- | --- |
| `src/NetParse-Ops-Lab-v0.3.1/requirements.txt` | 4249 | `9900` = 153 | 153 | 是 |
| `src/NetParse-Ops-Lab-v0.3.1/samples/SHA256SUMS.txt` | 4287 | `bf00` = 191 | 191 | 是 |
| `src/NetParse-Ops-Lab-v0.3.1/web/index.html` | 54205 | `bdc3` = 50109 | 50109 | 是 |
| `work/NetParse-Ops-Lab/SHA256SUMS.txt` | 8762 | `3a12` = 4666 | 4666 | 是 |

**校验方法**：对每个密文文件读取 header 中的明文长度，与还原文件的字节数比对；一致即说明还原长度正确，再结合"结尾完整"（`</body></html>`、完整哈希行、完整依赖行）即可判定还原无损。

本次 52 个文件的明文长度**逐一与容器 header 一致**，且全部以完整结构收尾。

> 已知边界：容器载荷本身是加密的，**长度一致不能证明字节完全相同**。若某文件在作者侧的版本与所选明文来源不同，只能由作者用自己环境里的明文副本核对。


## 2026-12-02 工作流更新：D31 取代本地 WSL 前置要求

本文件前述 D1–D6 记录的是 2026-11-30 透明加密事故后的历史本地工作树纪律，不应被误读为当前所有会话必须使用 WSL。自 D31 起，当前 NetParse 会话采用 GitHub 原生远程流程：通过 GitHub API 在 feature branch 上创建 blob/tree/commit 并更新 ref，所有代码先进入 PR；Project Integrity/plaintext guard 和 Parser CI 继续是硬门禁。本工作流不要求 WSL，也不要求在 Windows NTFS 本地工作区写入仓库文件。

历史透明加密事故、受影响文件及其恢复证据仍保留在本文件中；本补充只更新当前工作面，不改写历史事实。当前分支/会话必须以 `PROJECT_STATE.json`、`docs/11_长期研发总控台.md` 和对应 Actions 为准。
