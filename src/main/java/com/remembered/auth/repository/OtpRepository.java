package com.remembered.auth.repository;

import com.remembered.auth.entity.OtpRecord;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.stereotype.Repository;
import org.springframework.transaction.annotation.Transactional;

import java.time.LocalDateTime;
import java.util.Optional;

@Repository
public interface OtpRepository extends JpaRepository<OtpRecord, Long> {

    /** Latest unused OTP for a phone number */
    Optional<OtpRecord> findTopByPhoneAndUsedFalseOrderByCreatedAtDesc(String phone);

    /** Delete all OTPs (used or expired) for a phone — housekeeping after verify */
    @Modifying
    @Transactional
    @Query("DELETE FROM OtpRecord o WHERE o.phone = :phone")
    void deleteAllByPhone(String phone);

    /** Purge globally expired records — called by scheduled cleanup */
    @Modifying
    @Transactional
    @Query("DELETE FROM OtpRecord o WHERE o.expiresAt < :now")
    void deleteExpiredBefore(LocalDateTime now);
}
