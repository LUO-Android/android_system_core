/*
 * Copyright (C) 2026 The LineageOS Project
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#pragma once

#include <errno.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#ifdef __linux__
#include <linux/magic.h>
#include <sys/vfs.h>
#endif

#ifdef __ANDROID__
#include <selinux/android.h>
#include <selinux/selinux.h>
#endif

#include <cctype>
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

#ifndef TEMP_FAILURE_RETRY
#define TEMP_FAILURE_RETRY(exp)                \
    ({                                         \
        decltype(exp) _rc;                     \
        do {                                   \
            _rc = (exp);                       \
        } while (_rc == -1 && errno == EINTR); \
        _rc;                                   \
    })
#endif

namespace android {
namespace init {
namespace luo_serial {

constexpr const char* kPropRealSerial = "ro.luo.real_serialno";
constexpr const char* kPropCmdlineSerial = "ro.luo.cmdline_serialno";
constexpr const char* kPropSerialAware = "ro.luo.serial.aware";
constexpr const char* kPropEffectiveSerial = "sys.luo.effective_serialno";
constexpr const char* kPropCustomSerial = "persist.sys.luo.custom_serialno";
constexpr const char* kPropSerialPersisted = "sys.luo.serial.persisted";
constexpr const char* kCmdlineOverrideKey = "androidboot.luo.serialno";
constexpr const char* kCmdlineShortOverrideKey = "luo.serialno";
constexpr const char* kCmdlineSerialKey = "androidboot.serialno";
constexpr const char* kPersistFileContext = "u:object_r:luo_serial_persist_file:s0";
constexpr const char* kPersistSeenMarkerPath = "/data/property/luo_serial_persist_seen";

constexpr size_t kMaxCustomSerialLen = 32;
constexpr size_t kMaxHardwareSerialLen = 91;
constexpr size_t kMaxPersistFileBytes = 128;
constexpr gid_t kSystemGid = 1000;

inline bool EqualsIgnoreCaseAscii(const std::string& a, const char* b) {
    size_t i = 0;
    for (; i < a.size() && b[i] != '\0'; ++i) {
        if (std::tolower(static_cast<unsigned char>(a[i])) !=
            std::tolower(static_cast<unsigned char>(b[i]))) {
            return false;
        }
    }
    return i == a.size() && b[i] == '\0';
}

inline std::string TrimAscii(const std::string& raw) {
    size_t start = 0;
    while (start < raw.size() &&
           (raw[start] == ' ' || raw[start] == '\t' || raw[start] == '\r' ||
            raw[start] == '\n')) {
        ++start;
    }
    size_t end = raw.size();
    while (end > start &&
           (raw[end - 1] == ' ' || raw[end - 1] == '\t' || raw[end - 1] == '\r' ||
            raw[end - 1] == '\n')) {
        --end;
    }
    return raw.substr(start, end - start);
}

// Device-tree string properties are NUL-terminated; strip at most one trailing NUL
// while leaving any second/embedded NUL bytes intact so validation rejects them.
inline std::string StripTrailingDtNul(std::string raw) {
    if (!raw.empty() && raw.back() == '\0') {
        raw.pop_back();
    }
    return raw;
}

// Strict validator for user/cmdline-supplied custom serial numbers.
inline bool IsValidCustomSerial(const std::string& s) {
    if (s.empty() || s.size() > kMaxCustomSerialLen) {
        return false;
    }
    if (EqualsIgnoreCaseAscii(s, "unknown")) {
        return false;
    }
    for (unsigned char c : s) {
        const bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                        (c >= '0' && c <= '9') || c == '_' || c == '-';
        if (!ok) {
            return false;
        }
    }
    return true;
}

// Permissive validator for bootloader-provided hardware serial numbers.
inline bool IsValidHardwareSerial(const std::string& s) {
    if (s.empty() || s.size() > kMaxHardwareSerialLen) {
        return false;
    }
    if (EqualsIgnoreCaseAscii(s, "unknown")) {
        return false;
    }
    for (unsigned char c : s) {
        if (c <= 0x20 || c >= 0x7F) {
            return false;
        }
    }
    return true;
}

struct ResolvedBootSerial {
    std::string real_sn;
    std::string cmdline_sn;
    std::string effective_sn;
};

struct SerialOccurrence {
    std::string value;
    bool valid = false;
};

class BootSerialCollector {
  public:
    // Callers pass raw DT file bytes directly; StripTrailingDtNul runs once here.
    void AddDtSerial(const std::string& raw) {
        if (has_dt_serial_) {
            return;
        }
        std::string trimmed = TrimAscii(StripTrailingDtNul(raw));
        has_dt_serial_ = true;
        dt_serial_.valid = IsValidHardwareSerial(trimmed);
        if (dt_serial_.valid) {
            dt_serial_.value = trimmed;
        }
    }

    void AddDtExplicitOverride(const std::string& raw) {
        std::string trimmed = TrimAscii(StripTrailingDtNul(raw));
        if (IsValidCustomSerial(trimmed)) {
            dt_explicit_override_ = trimmed;
        }
    }

    // Always record occurrence order, including invalid/"unknown"/empty values, so
    // duplicate-occurrence provenance (boot.img first vs bootloader last) stays intact.
    void AddCmdlineSerial(const std::string& raw) {
        std::string trimmed = TrimAscii(raw);
        SerialOccurrence occ;
        occ.valid = IsValidHardwareSerial(trimmed);
        if (occ.valid) {
            occ.value = trimmed;
        }
        cmdline_serials_.push_back(occ);
    }

    void AddCmdlineExplicitOverride(const std::string& raw) {
        std::string trimmed = TrimAscii(raw);
        if (IsValidCustomSerial(trimmed)) {
            cmdline_explicit_override_ = trimmed;
        }
    }

    void AddBootconfigSerial(const std::string& raw) {
        std::string trimmed = TrimAscii(raw);
        SerialOccurrence occ;
        occ.valid = IsValidHardwareSerial(trimmed);
        if (occ.valid) {
            occ.value = trimmed;
        }
        bootconfig_serials_.push_back(occ);
    }

    void AddBootconfigExplicitOverride(const std::string& raw) {
        std::string trimmed = TrimAscii(raw);
        if (IsValidCustomSerial(trimmed)) {
            bootconfig_explicit_override_ = trimmed;
        }
    }

    void AddExplicitOverride(const std::string& raw) {
        AddCmdlineExplicitOverride(raw);
    }

    // Cross-source resolution is invariant to whether ProcessBootconfig runs
    // before or after ProcessKernelCmdline.
    ResolvedBootSerial Resolve() const {
        ResolvedBootSerial res;
        std::string real_sn;
        std::string implicit_override;

        auto fallback_bootconfig_or_dt = [&]() -> std::string {
            if (!bootconfig_serials_.empty() && bootconfig_serials_.back().valid) {
                return bootconfig_serials_.back().value;
            }
            if (has_dt_serial_ && dt_serial_.valid) {
                return dt_serial_.value;
            }
            return "";
        };

        auto fallback_dt = [&]() -> std::string {
            if (has_dt_serial_ && dt_serial_.valid) {
                return dt_serial_.value;
            }
            return "";
        };

        if (cmdline_serials_.size() >= 2) {
            if (cmdline_serials_.back().valid) {
                real_sn = cmdline_serials_.back().value;
            } else {
                real_sn = fallback_bootconfig_or_dt();
            }
            if (cmdline_serials_.front().valid &&
                IsValidCustomSerial(cmdline_serials_.front().value)) {
                implicit_override = cmdline_serials_.front().value;
            }
        } else if (cmdline_serials_.size() == 1 && !bootconfig_serials_.empty()) {
            if (bootconfig_serials_.back().valid) {
                real_sn = bootconfig_serials_.back().value;
            } else {
                real_sn = fallback_dt();
            }
            if (cmdline_serials_.front().valid &&
                IsValidCustomSerial(cmdline_serials_.front().value)) {
                implicit_override = cmdline_serials_.front().value;
            }
        } else if (cmdline_serials_.size() == 1) {
            if (has_dt_serial_ && dt_serial_.valid) {
                real_sn = dt_serial_.value;
                if (cmdline_serials_[0].valid &&
                    cmdline_serials_[0].value != dt_serial_.value &&
                    IsValidCustomSerial(cmdline_serials_[0].value)) {
                    implicit_override = cmdline_serials_[0].value;
                }
            } else if (cmdline_serials_[0].valid) {
                real_sn = cmdline_serials_[0].value;
            }
        } else if (bootconfig_serials_.size() >= 2) {
            if (bootconfig_serials_.back().valid) {
                real_sn = bootconfig_serials_.back().value;
            } else {
                real_sn = fallback_dt();
            }
            if (bootconfig_serials_.front().valid &&
                IsValidCustomSerial(bootconfig_serials_.front().value)) {
                implicit_override = bootconfig_serials_.front().value;
            }
        } else if (bootconfig_serials_.size() == 1) {
            if (has_dt_serial_ && dt_serial_.valid) {
                real_sn = dt_serial_.value;
                if (bootconfig_serials_[0].valid &&
                    bootconfig_serials_[0].value != dt_serial_.value &&
                    IsValidCustomSerial(bootconfig_serials_[0].value)) {
                    implicit_override = bootconfig_serials_[0].value;
                }
            } else if (bootconfig_serials_[0].valid) {
                real_sn = bootconfig_serials_[0].value;
            }
        } else {
            real_sn = fallback_dt();
        }

        std::string chosen_override;
        if (!cmdline_explicit_override_.empty()) {
            chosen_override = cmdline_explicit_override_;
        } else if (!bootconfig_explicit_override_.empty()) {
            chosen_override = bootconfig_explicit_override_;
        } else if (!dt_explicit_override_.empty()) {
            chosen_override = dt_explicit_override_;
        } else if (!implicit_override.empty()) {
            chosen_override = implicit_override;
        }

        res.real_sn = real_sn;
        if (!chosen_override.empty()) {
            res.effective_sn = chosen_override;
            if (chosen_override != real_sn) {
                res.cmdline_sn = chosen_override;
            }
        } else {
            res.effective_sn = real_sn;
        }
        return res;
    }

  private:
    bool has_dt_serial_ = false;
    SerialOccurrence dt_serial_;
    std::vector<SerialOccurrence> cmdline_serials_;
    std::vector<SerialOccurrence> bootconfig_serials_;
    std::string cmdline_explicit_override_;
    std::string bootconfig_explicit_override_;
    std::string dt_explicit_override_;
};

// Priority: engineering-mode persisted custom_sn > cmdline_sn > real_sn.
inline std::string ResolveEffectiveSerial(const std::string& custom_sn,
                                          const std::string& cmdline_sn,
                                          const std::string& real_sn) {
    if (IsValidCustomSerial(custom_sn)) {
        return custom_sn;
    }
    if (IsValidCustomSerial(cmdline_sn)) {
        return cmdline_sn;
    }
    if (IsValidHardwareSerial(real_sn)) {
        return real_sn;
    }
    return "";
}

inline bool WriteAllFd(int fd, const char* data, size_t len) {
    size_t written = 0;
    while (written < len) {
        ssize_t n = TEMP_FAILURE_RETRY(write(fd, data + written, len - written));
        if (n <= 0) {
            return false;
        }
        written += static_cast<size_t>(n);
    }
    return true;
}

inline bool FsyncDir(const std::string& dir_path) {
    int dir_fd = TEMP_FAILURE_RETRY(open(dir_path.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC));
    if (dir_fd < 0) {
        return false;
    }
    const bool synced = (fsync(dir_fd) == 0);
    const bool closed = (close(dir_fd) == 0);
    return synced && closed;
}

enum class PersistMountStatus {
    kMounted,
    kAbsent,
    kError,
};

struct PersistRootProbe {
    PersistMountStatus status = PersistMountStatus::kAbsent;
    std::string root;
    int err = 0;
};

inline PersistMountStatus ProbePersistCandidate(const char* path, int* out_err) {
    if (out_err != nullptr) *out_err = 0;
    struct stat st_root {};
    if (stat("/", &st_root) != 0) {
        if (out_err != nullptr) *out_err = errno;
        return PersistMountStatus::kError;
    }
    struct stat st_path {};
    if (stat(path, &st_path) != 0) {
        if (errno == ENOENT || errno == ENOTDIR) {
            return PersistMountStatus::kAbsent;
        }
        if (out_err != nullptr) *out_err = errno;
        return PersistMountStatus::kError;
    }
    if (!S_ISDIR(st_path.st_mode)) {
        return PersistMountStatus::kAbsent;
    }
    if (st_path.st_dev == st_root.st_dev) {
        return PersistMountStatus::kAbsent;
    }
#ifdef __linux__
    struct statfs sfs {};
    if (statfs(path, &sfs) != 0) {
        if (out_err != nullptr) *out_err = errno;
        return PersistMountStatus::kError;
    }
    constexpr unsigned long kRamfsMagic = 0x858458f6UL;
    const unsigned long ftype = static_cast<unsigned long>(sfs.f_type);
    if (ftype == static_cast<unsigned long>(TMPFS_MAGIC) || ftype == kRamfsMagic) {
        return PersistMountStatus::kAbsent;
    }
#endif
    return PersistMountStatus::kMounted;
}

inline PersistRootProbe ProbeMountedPersistRoot() {
    static constexpr const char* kCandidates[] = {
        "/mnt/vendor/persist",
        "/persist",
    };
    PersistRootProbe result;
    bool saw_error = false;
    int first_err = 0;
    for (const char* candidate : kCandidates) {
        int err = 0;
        PersistMountStatus st = ProbePersistCandidate(candidate, &err);
        if (st == PersistMountStatus::kMounted) {
            result.status = PersistMountStatus::kMounted;
            result.root = candidate;
            result.err = 0;
            return result;
        }
        if (st == PersistMountStatus::kError && !saw_error) {
            saw_error = true;
            first_err = err;
        }
    }
    if (saw_error) {
        result.status = PersistMountStatus::kError;
        result.err = first_err;
    } else {
        result.status = PersistMountStatus::kAbsent;
    }
    return result;
}

inline bool IsMountedPersistRoot(const char* path) {
    return ProbePersistCandidate(path, nullptr) == PersistMountStatus::kMounted;
}

inline std::string FindMountedPersistRoot() {
    auto probe = ProbeMountedPersistRoot();
    return probe.status == PersistMountStatus::kMounted ? probe.root : "";
}

enum class PersistReadStatus {
    kOk,
    kNotFound,
    kEmpty,
    kInvalid,
    kIoError,
};

struct PersistReadResult {
    PersistReadStatus status = PersistReadStatus::kIoError;
    std::string serial;
    int err = 0;
};

inline PersistReadResult ReadPersistedSerialFromRoot(const std::string& persist_root) {
    PersistReadResult res;
    if (persist_root.empty()) {
        res.status = PersistReadStatus::kIoError;
        res.err = EINVAL;
        return res;
    }

    const std::string path = persist_root + "/luo/serialno";
    int fd = TEMP_FAILURE_RETRY(open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW));
    if (fd < 0) {
        res.err = errno;
        // Reserve kNotFound strictly for confirmed missing file (ENOENT).
        // ENOTDIR indicates a non-directory path component (storage anomaly) -> kIoError.
        if (res.err == ENOENT) {
            res.status = PersistReadStatus::kNotFound;
        } else {
            res.status = PersistReadStatus::kIoError;
        }
        return res;
    }

    // Read until EOF up to kMaxPersistFileBytes + 1 to reject oversized/corrupt files
    // instead of accepting a truncated prefix.
    char buf[kMaxPersistFileBytes + 1];
    size_t total = 0;
    int read_err = 0;
    while (total < sizeof(buf)) {
        ssize_t n = TEMP_FAILURE_RETRY(read(fd, buf + total, sizeof(buf) - total));
        if (n < 0) {
            read_err = errno;
            break;
        }
        if (n == 0) {
            break;
        }
        total += static_cast<size_t>(n);
    }
    (void)close(fd);

    if (read_err != 0) {
        res.status = PersistReadStatus::kIoError;
        res.err = read_err;
        return res;
    }
    if (total > kMaxPersistFileBytes) {
        res.status = PersistReadStatus::kInvalid;
        return res;
    }

    // Reserve kEmpty strictly for an explicit 0-byte restore sentinel;
    // nonempty whitespace-only files are malformed and classified as kInvalid.
    if (total == 0) {
        res.status = PersistReadStatus::kEmpty;
        return res;
    }

    std::string trimmed = TrimAscii(std::string(buf, total));
    if (trimmed.empty() || !IsValidCustomSerial(trimmed)) {
        res.status = PersistReadStatus::kInvalid;
        return res;
    }
    res.status = PersistReadStatus::kOk;
    res.serial = trimmed;
    return res;
}

enum class PersistMarkerStatus {
    kPresent,
    kAbsent,
    kError,
};

inline PersistMarkerStatus ProbePersistSeenMarker(
    const char* marker_path = kPersistSeenMarkerPath) {
    if (marker_path == nullptr || *marker_path == '\0') {
        return PersistMarkerStatus::kError;
    }
    struct stat st {};
    if (lstat(marker_path, &st) == 0) {
        return S_ISREG(st.st_mode) ? PersistMarkerStatus::kPresent : PersistMarkerStatus::kError;
    }
    return (errno == ENOENT) ? PersistMarkerStatus::kAbsent : PersistMarkerStatus::kError;
}

inline bool RecordPersistSeenMarker(const char* marker_path = kPersistSeenMarkerPath) {
    if (marker_path == nullptr || *marker_path == '\0') {
        return false;
    }

    const std::string path(marker_path);
    const size_t slash = path.rfind('/');
    const std::string dir =
        (slash == std::string::npos) ? "." : (slash == 0 ? "/" : path.substr(0, slash));

    struct stat st {};
    if (lstat(marker_path, &st) == 0) {
        if (!S_ISREG(st.st_mode)) {
            return false;
        }
        // Always confirm parent directory durability before accepting an existing marker
        // so a prior failed FsyncDir(dir) cannot be bypassed on retry.
        return FsyncDir(dir);
    }
    if (errno != ENOENT) {
        return false;
    }

    const std::string tmp = path + ".tmp";

    if (unlink(tmp.c_str()) != 0 && errno != ENOENT) {
        return false;
    }
    int fd = TEMP_FAILURE_RETRY(
        open(tmp.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0600));
    if (fd < 0) {
        return false;
    }
    static constexpr char kMarkerPayload[] = "1\n";
    bool ok = WriteAllFd(fd, kMarkerPayload, sizeof(kMarkerPayload) - 1);
    if (ok) {
        ok = (fsync(fd) == 0);
    }
    if (close(fd) != 0) {
        ok = false;
    }
    if (!ok) {
        (void)unlink(tmp.c_str());
        return false;
    }
    if (rename(tmp.c_str(), path.c_str()) != 0) {
        (void)unlink(tmp.c_str());
        return false;
    }
    return FsyncDir(dir);
}

enum class PersistSnapshotKind {
    kMissing,
    kRawBytes,
    kUnrecoverable,
};

struct PersistFileSnapshot {
    PersistSnapshotKind kind = PersistSnapshotKind::kUnrecoverable;
    std::string raw_bytes;
};

inline PersistFileSnapshot SnapshotPersistedSerialFromRoot(const std::string& persist_root) {
    PersistFileSnapshot snap;
    if (persist_root.empty()) {
        return snap;
    }
    const std::string path = persist_root + "/luo/serialno";
    int fd = TEMP_FAILURE_RETRY(open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW));
    if (fd < 0) {
        if (errno == ENOENT) {
            snap.kind = PersistSnapshotKind::kMissing;
        }
        return snap;
    }
    struct stat st {};
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        (void)close(fd);
        return snap;
    }
    char buf[kMaxPersistFileBytes + 1];
    size_t total = 0;
    int read_err = 0;
    while (total < sizeof(buf)) {
        ssize_t n = TEMP_FAILURE_RETRY(read(fd, buf + total, sizeof(buf) - total));
        if (n < 0) {
            read_err = errno;
            break;
        }
        if (n == 0) {
            break;
        }
        total += static_cast<size_t>(n);
    }
    (void)close(fd);
    if (read_err != 0 || total > kMaxPersistFileBytes) {
        return snap;
    }
    snap.kind = PersistSnapshotKind::kRawBytes;
    snap.raw_bytes.assign(buf, total);
    return snap;
}

#ifdef __ANDROID__
class ScopedFsCreateCon {
  public:
    explicit ScopedFsCreateCon(const char* context) {
        if (context != nullptr && *context != '\0') {
            if (setfscreatecon(context) == 0) {
                active_ = true;
            }
        }
    }
    ~ScopedFsCreateCon() {
        if (active_) {
            (void)setfscreatecon(nullptr);
        }
    }
    bool active() const { return active_; }

  private:
    bool active_ = false;
};
#endif

enum class PersistWriteStatus {
    kSynced,             // Durable file updated and parent directory synced.
    kCommittedUnsynced,  // rename() succeeded on disk, then FsyncDir() failed.
    kFailedPreMutation,  // Failed before rename(); durable target file untouched.
};

// Atomically writes raw bytes to <persist_root>/luo/serialno with dedicated
// SELinux creation context and parent-directory fsync.
inline PersistWriteStatus WritePersistedRawBytesToRoot(const std::string& persist_root,
                                                       const std::string& payload,
                                                       bool apply_chown = true,
                                                       bool apply_selinux = true) {
    if (persist_root.empty()) {
        return PersistWriteStatus::kFailedPreMutation;
    }

    const std::string dir = persist_root + "/luo";
    const std::string target = dir + "/serialno";
    const std::string tmp = dir + "/serialno.tmp";

    if (mkdir(dir.c_str(), 0750) != 0) {
        if (errno != EEXIST) {
            return PersistWriteStatus::kFailedPreMutation;
        }
        struct stat dir_st {};
        if (lstat(dir.c_str(), &dir_st) != 0 || !S_ISDIR(dir_st.st_mode)) {
            return PersistWriteStatus::kFailedPreMutation;
        }
    }

    if (apply_chown) {
        if (chown(dir.c_str(), 0, kSystemGid) != 0 || chmod(dir.c_str(), 0750) != 0) {
            return PersistWriteStatus::kFailedPreMutation;
        }
    }
    // Always sync persist_root so a retry after an earlier failed parent sync
    // cannot bypass directory durability.
    if (!FsyncDir(persist_root)) {
        return PersistWriteStatus::kFailedPreMutation;
    }

    // Remove any stale temporary file so O_CREAT|O_EXCL creates a fresh inode
    // carrying the dedicated luo_serial_persist_file SELinux label from birth.
    if (unlink(tmp.c_str()) != 0 && errno != ENOENT) {
        return PersistWriteStatus::kFailedPreMutation;
    }

    int fd = -1;
    {
#ifdef __ANDROID__
        const bool use_selinux = apply_selinux && (is_selinux_enabled() > 0);
        ScopedFsCreateCon fscon(use_selinux ? kPersistFileContext : nullptr);
        if (use_selinux && !fscon.active()) {
            return PersistWriteStatus::kFailedPreMutation;
        }
#else
        (void)apply_selinux;
#endif
        fd = TEMP_FAILURE_RETRY(
            open(tmp.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0640));
    }
    if (fd < 0) {
        return PersistWriteStatus::kFailedPreMutation;
    }

    bool ok = payload.empty() || WriteAllFd(fd, payload.data(), payload.size());
    if (ok && apply_chown) {
        ok = (fchown(fd, 0, kSystemGid) == 0) && (fchmod(fd, 0640) == 0);
    }
    if (ok) {
        ok = (fsync(fd) == 0);
    }
    if (close(fd) != 0) {
        ok = false;
    }
    if (!ok) {
        (void)unlink(tmp.c_str());
        return PersistWriteStatus::kFailedPreMutation;
    }

#ifdef __ANDROID__
    if (apply_selinux && is_selinux_enabled() > 0) {
        // Ensure any pre-existing legacy target file carries luo_serial_persist_file
        // before atomic replacement; propagate failures rather than ignoring them.
        struct stat st {};
        if (lstat(target.c_str(), &st) == 0) {
            if (selinux_android_restorecon(target.c_str(), 0) != 0 && errno != ENOENT) {
                (void)unlink(tmp.c_str());
                return PersistWriteStatus::kFailedPreMutation;
            }
        }
    }
#endif

    if (rename(tmp.c_str(), target.c_str()) != 0) {
        (void)unlink(tmp.c_str());
        return PersistWriteStatus::kFailedPreMutation;
    }

    return FsyncDir(dir) ? PersistWriteStatus::kSynced : PersistWriteStatus::kCommittedUnsynced;
}

// Atomically persists either a custom serial ("<SN>\n") or an explicit cleared
// sentinel (0-byte file when `serial` is empty) so boot reconciliation can
// distinguish an intentionally restored device (kEmpty) from an uninitialized
// legacy device (kNotFound).
inline PersistWriteStatus SavePersistedSerialToRoot(const std::string& persist_root,
                                                    const std::string& serial,
                                                    bool apply_chown = true,
                                                    bool apply_selinux = true) {
    if (!serial.empty() && !IsValidCustomSerial(serial)) {
        return PersistWriteStatus::kFailedPreMutation;
    }
    const std::string payload = serial.empty() ? std::string() : (serial + "\n");
    return WritePersistedRawBytesToRoot(persist_root, payload, apply_chown, apply_selinux);
}

inline PersistWriteStatus RemovePersistedSerialFromRoot(const std::string& persist_root) {
    if (persist_root.empty()) {
        return PersistWriteStatus::kFailedPreMutation;
    }
    const std::string dir = persist_root + "/luo";
    const std::string target = dir + "/serialno";
    if (unlink(target.c_str()) != 0) {
        if (errno != ENOENT) {
            return PersistWriteStatus::kFailedPreMutation;
        }
        struct stat dir_st {};
        if (lstat(dir.c_str(), &dir_st) != 0 && errno == ENOENT) {
            return PersistWriteStatus::kSynced;
        }
    }
    return FsyncDir(dir) ? PersistWriteStatus::kSynced : PersistWriteStatus::kCommittedUnsynced;
}

inline PersistWriteStatus RestorePersistedSerialSnapshot(const std::string& persist_root,
                                                         const PersistFileSnapshot& snap,
                                                         bool apply_chown = true,
                                                         bool apply_selinux = true) {
    switch (snap.kind) {
        case PersistSnapshotKind::kMissing:
            return RemovePersistedSerialFromRoot(persist_root);
        case PersistSnapshotKind::kRawBytes:
            return WritePersistedRawBytesToRoot(persist_root, snap.raw_bytes, apply_chown,
                                                apply_selinux);
        case PersistSnapshotKind::kUnrecoverable:
            return PersistWriteStatus::kFailedPreMutation;
    }
    return PersistWriteStatus::kFailedPreMutation;
}

struct UsbUpdateResult {
    int attempted = 0;
    int succeeded = 0;
    int failed = 0;
};

inline UsbUpdateResult UpdateUsbSerialSysfs(const std::string& serial) {
    UsbUpdateResult res;
    static constexpr const char* kUsbSerialPaths[] = {
        "/config/usb_gadget/g1/strings/0x409/serialnumber",
        "/config/usb_gadget/g2/strings/0x409/serialnumber",
        "/config/usb_gadget/g1/functions/diag.diag/serial",
        "/sys/class/android_usb/android0/iSerial",
    };
    // Kernel configfs/sysfs store() ignores 0-byte writes; pass "\n" when clearing.
    const std::string payload = serial.empty() ? "\n" : serial;
    for (const char* path : kUsbSerialPaths) {
        int fd = TEMP_FAILURE_RETRY(open(path, O_WRONLY | O_CLOEXEC | O_NOFOLLOW));
        if (fd < 0) {
            if (errno == ENOENT || errno == ENOTDIR) {
                continue;
            }
            ++res.attempted;
            ++res.failed;
            continue;
        }
        ++res.attempted;
        const bool written = WriteAllFd(fd, payload.data(), payload.size());
        const bool closed = (close(fd) == 0);
        if (written && closed) {
            ++res.succeeded;
        } else {
            ++res.failed;
        }
    }
    return res;
}

}  // namespace luo_serial
}  // namespace init
}  // namespace android
