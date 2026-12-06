package com.bobsome1.watchdawg.sensor

/** Compares consecutive verified snapshots without inferring which apps or people caused a change. */
internal object SentinelPostureReview {
    private const val REVIEW_WINDOW_MILLIS = 5 * 60_000L

    fun accessReview(records: List<DeepSentinelEvidence.Record>): Boolean {
        if (records.size < 2) return false
        val before = records[records.lastIndex - 1]
        val after = records.last()
        val beforeClock = before.captureClock ?: return false
        val afterClock = after.captureClock ?: return false
        return beforeClock.bootCount == afterClock.bootCount &&
            afterClock.elapsedMillis - beforeClock.elapsedMillis in 1..REVIEW_WINDOW_MILLIS &&
            after.posture.accessibilityServices > before.posture.accessibilityServices &&
            after.posture.deviceAdmins > before.posture.deviceAdmins
    }
}
