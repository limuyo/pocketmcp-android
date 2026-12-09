package cc.limuyo.pocketmcp.model

enum class PermissionTier(
    val level: Int,
    val code: String,
    val title: String,
    val subtitle: String,
) {
    APPROVAL_REQUIRED(
        1,
        "TIER_01",
        "需要审核",
        "最低权限：全部 26 项工具每次调用均需手机端确认（30 秒超时自动拒绝）",
    ),
    FILES_READ_WRITE(
        2,
        "TIER_02",
        "文件读写",
        "文件读写、检索、打包、剪贴板与设备状态无感放行；删除、应用启动、界面操控与系统命令仍需确认",
    ),
    FULL_ACCESS(
        3,
        "TIER_03",
        "完全访问",
        "全部 26 项工具全开并无感自动执行（全盘文件读写删、应用控制、无障碍交互、系统命令）",
    ),
    ;

    companion object {
        fun fromLevel(level: Int): PermissionTier =
            values().firstOrNull { it.level == level } ?: APPROVAL_REQUIRED

        fun fromName(name: String?): PermissionTier {
            if (name.isNullOrBlank()) return APPROVAL_REQUIRED
            val normalized = name.trim()
            return values().firstOrNull {
                it.name.equals(normalized, ignoreCase = true) ||
                    it.code.equals(normalized, ignoreCase = true)
            } ?: APPROVAL_REQUIRED
        }
    }
}

data class PendingApproval(
    val id: String,
    val toolName: String,
    val summary: String,
    val createdAtMs: Long,
    val timeoutSec: Int = 30,
)

data class PairingRequest(
    val txId: String,
    val code: String,
    val clientName: String,
    val expiresAtMs: Long,
)

data class ServiceSnapshot(
    val running: Boolean = false,
    val tunnelConnected: Boolean = false,
    val haConnections: Int = 0,
    val tier: PermissionTier = PermissionTier.APPROVAL_REQUIRED,
    val publicUrl: String = "https://mcp.limuyo.loc.cc/mcp",
    val localPort: Int = 8765,
    val totalCalls: Long = 0L,
    val avgLatencyMs: Long = 0L,
    val activePairing: PairingRequest? = null,
    val pendingApprovals: List<PendingApproval> = emptyList(),
    val recentLogs: List<String> = emptyList(),
)
