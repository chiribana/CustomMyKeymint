# CustomMyKeymint 1.4.6 (344-d751de5)

## 新增
- WebUI：工具 → Keybox 与认证 → **修复 KeyBlob 错误**
  - 固定当前系统 `vb_key` / `vb_hash`
  - 停止 OMK 守护进程并清空 `/data/misc/keystore/omk/data`
  - 用于修复 `InvalidKeyBlob`、`VerificationFailed`、`ErrorCode(-33)`
  - 修复完成后必须重启；会清空 OMK 密钥数据库、PIF 配置和 RKP 暂存数据，请先确认或备份
- 模块更新地址改为本仓库：`kzktor/CustomMyKeymint`

## 版本
- 基础版本：`1.4.6`
- 构建版本：`344-d751de5`
