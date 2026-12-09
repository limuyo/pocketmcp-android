package cc.limuyo.pocketmcp.service

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.widget.Toast

/**
 * Handles the one-tap kill-switch action from the ongoing foreground notification.
 */
class KillActionReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent?) {
        if (intent?.action != PocketMcpService.ACTION_KILL_ALL) return
        PocketMcpService.killAndRevoke(context.applicationContext)
        Toast.makeText(
            context.applicationContext,
            "PocketMCP 已熔断停服并作废所有访问令牌",
            Toast.LENGTH_SHORT,
        ).show()
    }
}
