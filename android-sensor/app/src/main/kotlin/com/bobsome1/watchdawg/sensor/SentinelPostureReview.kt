package com.bobsome1.watchdawg.sensor

/** Compares consecutive verified snapshots without inferring which apps or people caused a change. */
internal object SentinelPostureReview {
    private const val REVIEW_WINDOW_MILLIS = 5 * 60_000L

    fun accessReviews(records: List<DeepSentinelEvidence.Record>): Map<Long, Long> =
        records.zipWithNext().mapNotNull { (before, after) ->
            if (matches(before, after)) after.sequence to before.sequence else null
        }.toMap()

    private fun matches(before: DeepSentinelEvidence.Record, after: DeepSentinelEvidence.Record): Boolean {
        if (before.sequence <= 0L || after.sequence <= before.sequence || after.sequence - before.sequence != 1L) {
            return false
        }
        val beforeClock = before.captureClock ?: return false
        val afterClock = after.captureClock ?: return false
        return beforeClock.bootCount == afterClock.bootCount &&
            afterClock.elapsedMillis - beforeClock.elapsedMillis in 1..REVIEW_WINDOW_MILLIS &&
            after.posture.accessibilityServices > before.posture.accessibilityServices &&
            after.posture.deviceAdmins > before.posture.deviceAdmins
    }
}
