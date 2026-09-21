package com.triminds.security.audit.domain.model;

import java.time.Instant;
import java.util.List;

public record ChainVerificationResult(
        boolean valid,
        long totalEntriesVerified,
        Long corruptedSequenceNumber,
        String errorMessage,
        List<Long> verifiedSequences,
        Instant verifiedAt
) {
    public static ChainVerificationResult valid(long count, List<Long> seqs) {
        return new ChainVerificationResult(true, count, null, "Chain integrity verified perfectly", seqs, Instant.now());
    }

    public static ChainVerificationResult corrupted(long corruptedSeq, String reason) {
        return new ChainVerificationResult(false, 0, corruptedSeq, reason, List.of(), Instant.now());
    }
}
