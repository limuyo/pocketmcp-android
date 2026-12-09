package cc.limuyo.pocketmcp.service

import android.accessibilityservice.AccessibilityService
import android.accessibilityservice.GestureDescription
import android.content.Intent
import android.graphics.Path
import android.graphics.Rect
import android.os.Bundle
import android.view.accessibility.AccessibilityEvent
import android.view.accessibility.AccessibilityNodeInfo
import java.util.ArrayDeque
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Enhanced AccessibilityService providing rootless UI tree inspection, text input,
 * tap/long-click/swipe gestures, and text wait polling for Tier 3 (FULL_ACCESS) automation.
 */
class PocketAccessibilityService : AccessibilityService() {

    companion object {
        @Volatile
        var instance: PocketAccessibilityService? = null
            private set

        fun isEnabled(): Boolean = instance != null
    }

    override fun onServiceConnected() {
        super.onServiceConnected()
        instance = this
    }

    override fun onAccessibilityEvent(event: AccessibilityEvent?) {
        // Pull-based inspection only; zero background event harvesting.
    }

    override fun onInterrupt() {
        // No ongoing speech or feedback to interrupt.
    }

    override fun onUnbind(intent: Intent?): Boolean {
        instance = null
        return super.onUnbind(intent)
    }

    override fun onDestroy() {
        instance = null
        super.onDestroy()
    }

    /**
     * Dumps a compact numbered UI node tree from the active window using BFS.
     */
    fun dumpUiTree(maxNodes: Int = 80): String {
        val root = rootInActiveWindow ?: return "[UI] 无可用活动窗口"
        val limit = maxNodes.coerceIn(1, 300)
        val sb = StringBuilder()
        val queue = ArrayDeque<AccessibilityNodeInfo>()
        queue.add(root)
        val rect = Rect()
        var index = 0

        while (queue.isNotEmpty() && index < limit) {
            val node = queue.poll() ?: continue
            val text = node.text?.toString()?.replace('\n', ' ')?.trim().orEmpty()
            val desc = node.contentDescription?.toString()?.replace('\n', ' ')?.trim().orEmpty()
            val resId = node.viewIdResourceName?.substringAfterLast('/')?.trim().orEmpty()
            val simpleClass = node.className?.toString()?.substringAfterLast('.') ?: "View"

            val flags = ArrayList<String>(4)
            if (node.isClickable) flags.add("click")
            if (node.isEditable) flags.add("edit")
            if (node.isScrollable) flags.add("scroll")
            if (node.isCheckable) flags.add(if (node.isChecked) "checked" else "unchecked")

            val meaningful = text.isNotEmpty() || desc.isNotEmpty() || resId.isNotEmpty() || flags.isNotEmpty()
            if (meaningful) {
                node.getBoundsInScreen(rect)
                sb.append('[').append(index).append("] ").append(simpleClass)
                if (text.isNotEmpty()) sb.append(" text=\"").append(text.take(80)).append('"')
                if (desc.isNotEmpty()) sb.append(" desc=\"").append(desc.take(80)).append('"')
                if (resId.isNotEmpty()) sb.append(" id=").append(resId)
                sb.append(" bounds=(")
                    .append(rect.left).append(',')
                    .append(rect.top).append(',')
                    .append(rect.right).append(',')
                    .append(rect.bottom).append(')')
                if (flags.isNotEmpty()) {
                    sb.append(" [").append(flags.joinToString(",")).append(']')
                }
                sb.append('\n')
                index++
            }

            val childCount = node.childCount
            for (i in 0 until childCount) {
                val child = node.getChild(i)
                if (child != null) {
                    queue.add(child)
                }
            }
        }

        if (index == 0) {
            return "[UI] 活动窗口未检测到可交互节点"
        }
        return sb.toString().trimEnd()
    }

    fun clickByText(query: String): Boolean {
        val target = findNodeByText(query) ?: return false
        var clickable: AccessibilityNodeInfo? = target
        while (clickable != null && !clickable.isClickable) {
            clickable = clickable.parent
        }
        if (clickable != null && clickable.performAction(AccessibilityNodeInfo.ACTION_CLICK)) {
            return true
        }
        val rect = Rect()
        target.getBoundsInScreen(rect)
        if (!rect.isEmpty) {
            return clickByCoord(rect.exactCenterX(), rect.exactCenterY())
        }
        return false
    }

    fun clickByCoord(x: Float, y: Float): Boolean {
        val path = Path().apply { moveTo(x, y) }
        val stroke = GestureDescription.StrokeDescription(path, 0L, 60L)
        return dispatchBlockingGesture(GestureDescription.Builder().addStroke(stroke).build())
    }

    fun longClick(x: Float, y: Float, durationMs: Long = 700L): Boolean {
        val dur = durationMs.coerceIn(300L, 3_000L)
        val path = Path().apply { moveTo(x, y) }
        val stroke = GestureDescription.StrokeDescription(path, 0L, dur)
        return dispatchBlockingGesture(GestureDescription.Builder().addStroke(stroke).build())
    }

    fun longClickByText(query: String, durationMs: Long = 700L): Boolean {
        val target = findNodeByText(query) ?: return false
        var cur: AccessibilityNodeInfo? = target
        while (cur != null && !cur.isLongClickable) {
            cur = cur.parent
        }
        if (cur != null && cur.performAction(AccessibilityNodeInfo.ACTION_LONG_CLICK)) {
            return true
        }
        val rect = Rect()
        target.getBoundsInScreen(rect)
        if (!rect.isEmpty) {
            return longClick(rect.exactCenterX(), rect.exactCenterY(), durationMs)
        }
        return false
    }

    /**
     * Inputs text into the currently focused editable field, a target field matched by hint/text,
     * or the first editable node in the active window using ACTION_SET_TEXT.
     */
    fun inputText(text: String, targetText: String? = null): Boolean {
        val root = rootInActiveWindow ?: return false
        var editNode: AccessibilityNodeInfo? = null

        if (!targetText.isNullOrBlank()) {
            val matched = findNodeByText(targetText)
            if (matched != null) {
                editNode = if (matched.isEditable) matched else findEditableDescendantOrParent(matched)
            }
        }
        if (editNode == null) {
            val focused = root.findFocus(AccessibilityNodeInfo.FOCUS_INPUT)
            if (focused != null && focused.isEditable) {
                editNode = focused
            }
        }
        if (editNode == null) {
            editNode = findFirstEditableNode(root)
        }
        if (editNode == null) return false

        editNode.performAction(AccessibilityNodeInfo.ACTION_FOCUS)
        val args = Bundle().apply {
            putCharSequence(AccessibilityNodeInfo.ACTION_ARGUMENT_SET_TEXT_CHARSEQUENCE, text)
        }
        return editNode.performAction(AccessibilityNodeInfo.ACTION_SET_TEXT, args)
    }

    fun swipe(
        startX: Float,
        startY: Float,
        endX: Float,
        endY: Float,
        durationMs: Long = 300L,
    ): Boolean {
        val dur = durationMs.coerceIn(50L, 3_000L)
        val path = Path().apply {
            moveTo(startX, startY)
            lineTo(endX, endY)
        }
        val stroke = GestureDescription.StrokeDescription(path, 0L, dur)
        return dispatchBlockingGesture(GestureDescription.Builder().addStroke(stroke).build())
    }

    /**
     * Polls the active window until a node containing the target text appears or timeout expires.
     */
    fun waitForText(text: String, timeoutMs: Long = 5_000L): Map<String, Any> {
        val needle = text.trim()
        if (needle.isEmpty()) {
            return mapOf("found" to false, "error" to "empty_text")
        }
        val limitMs = timeoutMs.coerceIn(200L, 30_000L)
        val startMs = System.currentTimeMillis()
        val deadline = startMs + limitMs

        while (System.currentTimeMillis() <= deadline) {
            val matched = findNodeByText(needle)
            if (matched != null) {
                val rect = Rect()
                matched.getBoundsInScreen(rect)
                val label = matched.text?.toString()
                    ?: matched.contentDescription?.toString()
                    ?: needle
                return mapOf(
                    "found" to true,
                    "text" to needle,
                    "matched_text" to label,
                    "elapsed_ms" to (System.currentTimeMillis() - startMs),
                    "bounds" to "${rect.left},${rect.top},${rect.right},${rect.bottom}",
                )
            }
            try {
                Thread.sleep(250L)
            } catch (_: InterruptedException) {
                break
            }
        }

        return mapOf(
            "found" to false,
            "text" to needle,
            "elapsed_ms" to (System.currentTimeMillis() - startMs),
        )
    }

    fun executeAction(action: String, args: Map<String, Any?>): String {
        return when (action.lowercase().trim()) {
            "dump_tree", "dump_screen" -> {
                val maxNodes = args.intArg("max_nodes", 80)
                dumpUiTree(maxNodes)
            }
            "click_text" -> {
                val text = args["text"]?.toString()?.trim().orEmpty()
                if (text.isEmpty()) return "error: missing text"
                if (clickByText(text)) "ok: clicked '$text'" else "error: text not found '$text'"
            }
            "click_coord", "tap" -> {
                val x = args.floatArg("x") ?: return "error: missing x"
                val y = args.floatArg("y") ?: return "error: missing y"
                if (clickByCoord(x, y)) "ok: tapped ($x, $y)" else "error: gesture failed"
            }
            "long_click" -> {
                val duration = args.longArg("duration_ms", 700L)
                val text = args["text"]?.toString()?.trim().orEmpty()
                if (text.isNotEmpty()) {
                    if (longClickByText(text, duration)) "ok: long clicked '$text'" else "error: text not found '$text'"
                } else {
                    val x = args.floatArg("x") ?: return "error: missing x or text"
                    val y = args.floatArg("y") ?: return "error: missing y"
                    if (longClick(x, y, duration)) "ok: long clicked ($x, $y)" else "error: gesture failed"
                }
            }
            "input_text", "set_text" -> {
                val text = args["text"]?.toString() ?: return "error: missing text"
                val target = args["target"]?.toString()?.trim()
                if (inputText(text, target)) "ok: input text (${text.length} chars)" else "error: no editable field found"
            }
            "swipe" -> {
                val x1 = args.floatArg("start_x") ?: args.floatArg("x1") ?: return "error: missing start_x"
                val y1 = args.floatArg("start_y") ?: args.floatArg("y1") ?: return "error: missing start_y"
                val x2 = args.floatArg("end_x") ?: args.floatArg("x2") ?: return "error: missing end_x"
                val y2 = args.floatArg("end_y") ?: args.floatArg("y2") ?: return "error: missing end_y"
                val duration = args.longArg("duration_ms", 300L)
                if (swipe(x1, y1, x2, y2, duration)) "ok: swiped" else "error: swipe failed"
            }
            "back" -> if (performGlobalAction(GLOBAL_ACTION_BACK)) "ok: back" else "error: back failed"
            "home" -> if (performGlobalAction(GLOBAL_ACTION_HOME)) "ok: home" else "error: home failed"
            "recents" -> if (performGlobalAction(GLOBAL_ACTION_RECENTS)) "ok: recents" else "error: recents failed"
            else -> "error: unsupported ui action '$action'"
        }
    }

    private fun findNodeByText(query: String): AccessibilityNodeInfo? {
        val root = rootInActiveWindow ?: return null
        val needle = query.trim()
        if (needle.isEmpty()) return null

        val direct = root.findAccessibilityNodeInfosByText(needle)
        if (!direct.isNullOrEmpty()) {
            return direct.firstOrNull { it.isVisibleToUser } ?: direct.first()
        }

        val queue = ArrayDeque<AccessibilityNodeInfo>()
        queue.add(root)
        while (queue.isNotEmpty()) {
            val node = queue.poll() ?: continue
            val t = node.text?.toString().orEmpty()
            val d = node.contentDescription?.toString().orEmpty()
            if (t.contains(needle, ignoreCase = true) || d.contains(needle, ignoreCase = true)) {
                return node
            }
            for (i in 0 until node.childCount) {
                node.getChild(i)?.let { queue.add(it) }
            }
        }
        return null
    }

    private fun findEditableDescendantOrParent(node: AccessibilityNodeInfo): AccessibilityNodeInfo? {
        val queue = ArrayDeque<AccessibilityNodeInfo>()
        queue.add(node)
        while (queue.isNotEmpty()) {
            val cur = queue.poll() ?: continue
            if (cur.isEditable) return cur
            for (i in 0 until cur.childCount) {
                cur.getChild(i)?.let { queue.add(it) }
            }
        }
        var parent = node.parent
        while (parent != null) {
            if (parent.isEditable) return parent
            parent = parent.parent
        }
        return null
    }

    private fun findFirstEditableNode(root: AccessibilityNodeInfo): AccessibilityNodeInfo? {
        val queue = ArrayDeque<AccessibilityNodeInfo>()
        queue.add(root)
        while (queue.isNotEmpty()) {
            val cur = queue.poll() ?: continue
            if (cur.isEditable && cur.isVisibleToUser) return cur
            for (i in 0 until cur.childCount) {
                cur.getChild(i)?.let { queue.add(it) }
            }
        }
        return null
    }

    private fun dispatchBlockingGesture(gesture: GestureDescription): Boolean {
        val latch = CountDownLatch(1)
        val success = AtomicBoolean(false)
        val dispatched = dispatchGesture(
            gesture,
            object : GestureResultCallback() {
                override fun onCompleted(gestureDescription: GestureDescription?) {
                    success.set(true)
                    latch.countDown()
                }

                override fun onCancelled(gestureDescription: GestureDescription?) {
                    success.set(false)
                    latch.countDown()
                }
            },
            null,
        )
        if (!dispatched) return false
        latch.await(4, TimeUnit.SECONDS)
        return success.get()
    }

    private fun Map<String, Any?>.floatArg(key: String): Float? {
        val v = this[key] ?: return null
        return when (v) {
            is Number -> v.toFloat()
            is String -> v.toFloatOrNull()
            else -> null
        }
    }

    private fun Map<String, Any?>.longArg(key: String, default: Long): Long {
        val v = this[key] ?: return default
        return when (v) {
            is Number -> v.toLong()
            is String -> v.toLongOrNull() ?: default
            else -> default
        }
    }

    private fun Map<String, Any?>.intArg(key: String, default: Int): Int {
        val v = this[key] ?: return default
        return when (v) {
            is Number -> v.toInt()
            is String -> v.toIntOrNull() ?: default
            else -> default
        }
    }
}
