package com.bobsome1.watchdawg.sensor

/** Compares consecutive verified snapshots without inferring which apps or people caused a change. */
internal object SentinelPostureReview {
    private const val REVIEW_WINDOW_MILLIS = 5 * 60_000L

    fun accessReview(records: List<DeepSentinelEvidence.Record>): Boolean {
        if (records.size < 2) return false
        val before = records[records.lastIndex - 1]
        val after = records.last()
        return before.recordedAtMillis > 0 && after.recordedAtMillis > before.recordedAtMillis &&
            after.recordedAtMillis - before.recordedAtMillis <= REVIEW_WINDOW_MILLIS &&
            after.posture.accessibilityServices > before.posture.accessibilityServices &&
            after.posture.deviceAdmins > before.posture.deviceAdmins
    }
}
