#include <android/binder_ibinder.h>
#include <android/binder_parcel.h>
#include <android/binder_status.h>
#include <android/log.h>
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <map>
#include <mutex>
#include <string>
#include <vector>

#define LOG_TAG "CryptoengAidlBridge"
#include "bridge_log.h"

// Platform LL-NDK libbinder_ndk symbols
extern "C" {
binder_status_t AServiceManager_addService(AIBinder* binder, const char* instance);
bool ABinderProcess_setThreadPoolMaxThreadCount(uint32_t numThreads);
void ABinderProcess_startThreadPool(void);
void ABinderProcess_joinThreadPool(void);
void AIBinder_markVintfStability(AIBinder* binder);
}

// ============================================================================
// ColorOS 17 vendor.oplus.hardware.cryptoeng.ICryptoeng V1 AIDL Constants
// Verified from /system_ext/framework/vendor.oplus.hardware.cryptoeng-V1-java.jar
// ============================================================================
static constexpr const char* kICryptoengDescriptor = "vendor.oplus.hardware.cryptoeng.ICryptoeng";
static constexpr const char* kICryptoengInstance =
        "vendor.oplus.hardware.cryptoeng.ICryptoeng/default";
static constexpr int32_t kAidlCryptoengVersion = 1;
static constexpr const char* kAidlCryptoengHash = "765136eb397eb5b85ee1e089d8fec72c15e266b3";

static constexpr transaction_code_t kTxCryptoengInvokeCommand = 1;
static constexpr transaction_code_t kTxGetInterfaceVersion = 16777215;
static constexpr transaction_code_t kTxGetInterfaceHash = 16777214;

// ============================================================================
// ColorOS Privacy Password Management Service (PMS) & RPMB Wire Protocol
// Verified from SafeCenter.apk (MethodType, MethodParamType, MethodBuffer,
// RpmbResultParser, PrivacyPasswordUtils), Settings.apk (PrivacyPasswordController),
// and oplus-services.jar (OplusCustomizeStorageIntoRpmbHelper).
// All int32 values are BIG-ENDIAN (Java DataOutputStream / DataInputStream).
// ============================================================================
static constexpr int32_t CE_CMD_PMS_ENROLL = 4001;
static constexpr int32_t CE_CMD_PMS_VERIFY = 4002;
static constexpr int32_t CE_CMD_PMS_MODIFY = 4003;
static constexpr int32_t CE_CMD_PMS_DELETE = 4004;
static constexpr int32_t CE_CMD_PMS_GET_INFO = 4005;
static constexpr int32_t CE_CMD_PMS_REQUEST_ENCRYPT_DATA = 4006;
static constexpr int32_t CE_CMD_PMS_RESET_ALL_DATA = 4007;

static constexpr int32_t CE_CMD_RPMB_WRITE_CUSTOMIZE_MSG = 5011;
static constexpr int32_t CE_CMD_RPMB_READ_CUSTOMIZE_MSG = 5012;

[[maybe_unused]] static constexpr int32_t PMS_VERSION_T = 200;
static constexpr int32_t PMS_TYPE_T = 201;
static constexpr int32_t PMS_PWD_INFO_T = 202;
static constexpr int32_t PMS_SECURE_INFO_BUFFER_T = 203;
static constexpr int32_t PMS_VERIFY_TYPE_T = 204;
static constexpr int32_t PMS_VERIFY_BUFFER_T = 205;
static constexpr int32_t PMS_CHALLENGE_T = 206;
static constexpr int32_t PMS_INFO_TYPE_T = 207;
static constexpr int32_t PMS_INFO_BUFFER_T = 208;
static constexpr int32_t PMS_HANDLER_T = 209;
static constexpr int32_t PMS_PWD_TYPE_T = 210;
static constexpr int32_t PMS_PWD_RETRY_COUNT_LEFT_T = 211;
static constexpr int32_t PMS_PWD_LOCK_TIME_LEFT_T = 212;
static constexpr int32_t PMS_COMMON_BUFFER0_T = 213;
static constexpr int32_t PMS_HIDE_EMAIL_T = 217;
static constexpr int32_t PMS_ENC_BUFFER_T = 218;
static constexpr int32_t PMS_SECURE_QUESTION_RETRY_COUNT_LEFT_T = 219;
static constexpr int32_t PMS_SECURE_QUESTION_LOCK_TIME_LEFT_T = 220;
[[maybe_unused]] static constexpr int32_t PMS_LATEST_SECURE_RULES_T = 221;

static constexpr int32_t CUSTOMIZE_MSG_WRITE_DATA_T = 310;
static constexpr int32_t CUSTOMIZE_MSG_READ_DATA_T = 311;

static constexpr int32_t PMS_VERIFY_USE_PWD = 1;
static constexpr int32_t PMS_VERIFY_USE_SECURE_QUESTION = 2;
static constexpr int32_t PMS_VERIFY_USE_ACCOUNT = 3;
static constexpr int32_t PMS_VERIFY_USE_EMAIL = 4;
static constexpr int32_t PMS_VERIFY_USE_FINGERPRINT = 5;
static constexpr int32_t PMS_VERIFY_USE_FACE = 6;
static constexpr int32_t PMS_VERIFY_USE_IRIS = 7;
static constexpr int32_t PMS_VERIFY_USE_TOKEN = 8;
static constexpr int32_t PMS_VERIFY_USE_EMAIL_EX1 = 10;

static constexpr int32_t kDefaultMaxRetries = 5;
static constexpr int32_t kLockoutSeconds = 30;
static constexpr size_t kHandlerLen = 8;
static constexpr size_t kSha256Len = 32;
static constexpr size_t kChallengeLen = 64;

static std::string gStorageDir = "/data/vendor_de/0/cryptoeng";
static std::string gStateFile = "/data/vendor_de/0/cryptoeng/pms_state_v1.bin";
static std::string gRpmbCustomFile = "/data/vendor_de/0/cryptoeng/rpmb_custom.bin";

namespace {

// ============================================================================
// Self-contained FIPS 180-4 SHA-256 (zero external OpenSSL / libcrypto needed)
// ============================================================================
class Sha256 {
public:
    Sha256() { reset(); }

    void reset() {
        h_[0] = 0x6a09e667u;
        h_[1] = 0xbb67ae85u;
        h_[2] = 0x3c6ef372u;
        h_[3] = 0xa54ff53au;
        h_[4] = 0x510e527fu;
        h_[5] = 0x9b05688cu;
        h_[6] = 0x1f83d9abu;
        h_[7] = 0x5be0cd19u;
        totalBits_ = 0;
        bufLen_ = 0;
    }

    void update(const uint8_t* data, size_t len) {
        for (size_t i = 0; i < len; ++i) {
            buf_[bufLen_++] = data[i];
            totalBits_ += 8;
            if (bufLen_ == 64) {
                compress(buf_);
                bufLen_ = 0;
            }
        }
    }

    std::array<uint8_t, 32> finish() {
        uint64_t bitLen = totalBits_;
        buf_[bufLen_++] = 0x80;
        if (bufLen_ > 56) {
            while (bufLen_ < 64) buf_[bufLen_++] = 0;
            compress(buf_);
            bufLen_ = 0;
        }
        while (bufLen_ < 56) buf_[bufLen_++] = 0;
        for (int i = 7; i >= 0; --i) {
            buf_[bufLen_++] = static_cast<uint8_t>((bitLen >> (i * 8)) & 0xffu);
        }
        compress(buf_);
        std::array<uint8_t, 32> digest{};
        for (int i = 0; i < 8; ++i) {
            digest[i * 4 + 0] = static_cast<uint8_t>((h_[i] >> 24) & 0xffu);
            digest[i * 4 + 1] = static_cast<uint8_t>((h_[i] >> 16) & 0xffu);
            digest[i * 4 + 2] = static_cast<uint8_t>((h_[i] >> 8) & 0xffu);
            digest[i * 4 + 3] = static_cast<uint8_t>(h_[i] & 0xffu);
        }
        return digest;
    }

    static std::array<uint8_t, 32> hash(const uint8_t* data, size_t len) {
        Sha256 s;
        s.update(data, len);
        return s.finish();
    }

private:
    static inline uint32_t rotr(uint32_t x, uint32_t n) { return (x >> n) | (x << (32 - n)); }

    void compress(const uint8_t block[64]) {
        static constexpr uint32_t k[64] = {
                0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u, 0x3956c25bu, 0x59f111f1u,
                0x923f82a4u, 0xab1c5ed5u, 0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u,
                0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u, 0xe49b69c1u, 0xefbe4786u,
                0x0fc19dc6u, 0x240ca1ccu, 0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
                0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u, 0xc6e00bf3u, 0xd5a79147u,
                0x06ca6351u, 0x14292967u, 0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u,
                0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u, 0xa2bfe8a1u, 0xa81a664bu,
                0xc24b8b70u, 0xc76c51a3u, 0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
                0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u, 0x391c0cb3u, 0x4ed8aa4au,
                0x5b9cca4fu, 0x682e6ff3u, 0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u,
                0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u};
        uint32_t w[64];
        for (int i = 0; i < 16; ++i) {
            w[i] = (static_cast<uint32_t>(block[i * 4 + 0]) << 24) |
                   (static_cast<uint32_t>(block[i * 4 + 1]) << 16) |
                   (static_cast<uint32_t>(block[i * 4 + 2]) << 8) |
                   static_cast<uint32_t>(block[i * 4 + 3]);
        }
        for (int i = 16; i < 64; ++i) {
            uint32_t s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >> 3);
            uint32_t s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16] + s0 + w[i - 7] + s1;
        }
        uint32_t a = h_[0], b = h_[1], c = h_[2], d = h_[3];
        uint32_t e = h_[4], f = h_[5], g = h_[6], h = h_[7];
        for (int i = 0; i < 64; ++i) {
            uint32_t S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
            uint32_t ch = (e & f) ^ ((~e) & g);
            uint32_t temp1 = h + S1 + ch + k[i] + w[i];
            uint32_t S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
            uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
            uint32_t temp2 = S0 + maj;
            h = g;
            g = f;
            f = e;
            e = d + temp1;
            d = c;
            c = b;
            b = a;
            a = temp1 + temp2;
        }
        h_[0] += a;
        h_[1] += b;
        h_[2] += c;
        h_[3] += d;
        h_[4] += e;
        h_[5] += f;
        h_[6] += g;
        h_[7] += h;
    }

    uint32_t h_[8]{};
    uint64_t totalBits_ = 0;
    uint8_t buf_[64]{};
    size_t bufLen_ = 0;
};

// ============================================================================
// Big-endian serialization helpers
// ============================================================================
static inline int32_t readBE32(const uint8_t* p) {
    uint32_t u = (static_cast<uint32_t>(p[0]) << 24) | (static_cast<uint32_t>(p[1]) << 16) |
                 (static_cast<uint32_t>(p[2]) << 8) | static_cast<uint32_t>(p[3]);
    return static_cast<int32_t>(u);
}

static inline void appendBE32(std::vector<uint8_t>& out, int32_t v) {
    uint32_t u = static_cast<uint32_t>(v);
    out.push_back(static_cast<uint8_t>((u >> 24) & 0xffu));
    out.push_back(static_cast<uint8_t>((u >> 16) & 0xffu));
    out.push_back(static_cast<uint8_t>((u >> 8) & 0xffu));
    out.push_back(static_cast<uint8_t>(u & 0xffu));
}

static bool fillRandomBytes(uint8_t* dst, size_t len) {
    int fd = open("/dev/urandom", O_RDONLY | O_CLOEXEC);
    if (fd >= 0) {
        size_t got = 0;
        while (got < len) {
            ssize_t r = read(fd, dst + got, len - got);
            if (r <= 0) break;
            got += static_cast<size_t>(r);
        }
        close(fd);
        if (got == len) {
            bool allZero = true;
            for (size_t i = 0; i < len; ++i) {
                if (dst[i] != 0) {
                    allZero = false;
                    break;
                }
            }
            if (allZero && len > 0) dst[0] = 0x5au;
            return true;
        }
    }
    // Fallback deterministic non-zero entropy if /dev/urandom unavailable
    struct timespec ts {};
    clock_gettime(CLOCK_MONOTONIC, &ts);
    uint64_t seed = static_cast<uint64_t>(ts.tv_nsec) ^
                    (static_cast<uint64_t>(ts.tv_sec) << 32) ^
                    static_cast<uint64_t>(getpid());
    for (size_t i = 0; i < len; ++i) {
        seed = seed * 6364136223846793005ULL + 1442695040888963407ULL;
        dst[i] = static_cast<uint8_t>((seed >> 33) & 0xffu);
    }
    if (len > 0 && dst[0] == 0) dst[0] = 0xa5u;
    return true;
}

static bool constantTimeEq(const uint8_t* a, const uint8_t* b, size_t len) {
    uint8_t diff = 0;
    for (size_t i = 0; i < len; ++i) {
        diff |= (a[i] ^ b[i]);
    }
    return diff == 0;
}

static int64_t nowSeconds() {
    struct timespec ts {};
    clock_gettime(CLOCK_REALTIME, &ts);
    return static_cast<int64_t>(ts.tv_sec);
}

// ============================================================================
// Persisted PMS state per systemType (1 = Privacy Password, 2 = Screen Lock)
// ============================================================================
struct PmsEntry {
    int32_t systemType = 1;
    bool enrolled = false;
    int32_t pwdType = 0;  // 0=UNSPECIFIED, 1=NUM4, 2=NUM6, 3=NUM_COMPLEX, 4=COMPLEX, 5=PATTERN
    std::array<uint8_t, kSha256Len> pwdHash{};
    std::array<uint8_t, kHandlerLen> handler{};
    bool hasAnswer = false;
    std::array<uint8_t, kSha256Len> answerHash{};
    std::string email;
    int32_t pwdRetryLeft = kDefaultMaxRetries;
    int64_t pwdLockUntil = 0;
    int32_t qRetryLeft = kDefaultMaxRetries;
    int64_t qLockUntil = 0;
    bool hasChallenge = false;
    std::array<uint8_t, kChallengeLen> challenge{};
};

static std::mutex gMutex;
static std::map<int32_t, PmsEntry> gEntries;
static bool gStateLoaded = false;

static constexpr uint32_t kStateMagic = 0x43455053u;  // "CEPS"
static constexpr uint32_t kStateVersion = 1;

static void ensureStorageDir() {
    mkdir(gStorageDir.c_str(), 0770);
}

static bool saveStateLocked() {
    ensureStorageDir();
    std::vector<uint8_t> buf;
    appendBE32(buf, static_cast<int32_t>(kStateMagic));
    appendBE32(buf, static_cast<int32_t>(kStateVersion));
    appendBE32(buf, static_cast<int32_t>(gEntries.size()));
    for (const auto& kv : gEntries) {
        const PmsEntry& e = kv.second;
        appendBE32(buf, e.systemType);
        appendBE32(buf, e.enrolled ? 1 : 0);
        appendBE32(buf, e.pwdType);
        buf.insert(buf.end(), e.pwdHash.begin(), e.pwdHash.end());
        buf.insert(buf.end(), e.handler.begin(), e.handler.end());
        appendBE32(buf, e.hasAnswer ? 1 : 0);
        buf.insert(buf.end(), e.answerHash.begin(), e.answerHash.end());
        appendBE32(buf, static_cast<int32_t>(e.email.size()));
        buf.insert(buf.end(), e.email.begin(), e.email.end());
        appendBE32(buf, e.pwdRetryLeft);
        appendBE32(buf, static_cast<int32_t>(e.pwdLockUntil >> 32));
        appendBE32(buf, static_cast<int32_t>(e.pwdLockUntil & 0xffffffffLL));
        appendBE32(buf, e.qRetryLeft);
        appendBE32(buf, static_cast<int32_t>(e.qLockUntil >> 32));
        appendBE32(buf, static_cast<int32_t>(e.qLockUntil & 0xffffffffLL));
    }

    std::string tmp = gStateFile + ".tmp";
    int fd = open(tmp.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    if (fd < 0) {
        ALOGE("open(%s) failed: errno=%d (%s)", tmp.c_str(), errno, strerror(errno));
        return false;
    }
    size_t written = 0;
    while (written < buf.size()) {
        ssize_t w = write(fd, buf.data() + written, buf.size() - written);
        if (w <= 0) {
            ALOGE("write(%s) failed: errno=%d", tmp.c_str(), errno);
            close(fd);
            unlink(tmp.c_str());
            return false;
        }
        written += static_cast<size_t>(w);
    }
    fsync(fd);
    close(fd);
    if (rename(tmp.c_str(), gStateFile.c_str()) != 0) {
        ALOGE("rename(%s -> %s) failed: errno=%d", tmp.c_str(), gStateFile.c_str(), errno);
        return false;
    }
    return true;
}

static void loadStateLocked() {
    if (gStateLoaded) return;
    gStateLoaded = true;
    int fd = open(gStateFile.c_str(), O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        ALOGI("No existing PMS state at %s (fresh setup)", gStateFile.c_str());
        return;
    }
    std::vector<uint8_t> buf;
    uint8_t tmp[4096];
    ssize_t r = 0;
    while ((r = read(fd, tmp, sizeof(tmp))) > 0) {
        buf.insert(buf.end(), tmp, tmp + r);
        if (buf.size() > 1024 * 1024) break;
    }
    close(fd);

    size_t off = 0;
    auto need = [&](size_t n) { return off + n <= buf.size(); };
    if (!need(12)) return;
    uint32_t magic = static_cast<uint32_t>(readBE32(buf.data() + off));
    off += 4;
    uint32_t ver = static_cast<uint32_t>(readBE32(buf.data() + off));
    off += 4;
    int32_t count = readBE32(buf.data() + off);
    off += 4;
    if (magic != kStateMagic || ver != kStateVersion || count < 0 || count > 32) {
        ALOGW("Invalid PMS state header (magic=0x%x ver=%u count=%d)", magic, ver, count);
        return;
    }
    for (int32_t i = 0; i < count; ++i) {
        PmsEntry e;
        if (!need(12 + kSha256Len + kHandlerLen + 4 + kSha256Len + 4)) return;
        e.systemType = readBE32(buf.data() + off);
        off += 4;
        e.enrolled = (readBE32(buf.data() + off) != 0);
        off += 4;
        e.pwdType = readBE32(buf.data() + off);
        off += 4;
        memcpy(e.pwdHash.data(), buf.data() + off, kSha256Len);
        off += kSha256Len;
        memcpy(e.handler.data(), buf.data() + off, kHandlerLen);
        off += kHandlerLen;
        e.hasAnswer = (readBE32(buf.data() + off) != 0);
        off += 4;
        memcpy(e.answerHash.data(), buf.data() + off, kSha256Len);
        off += kSha256Len;
        int32_t emailLen = readBE32(buf.data() + off);
        off += 4;
        if (emailLen < 0 || emailLen > 512 || !need(static_cast<size_t>(emailLen) + 24)) return;
        e.email.assign(reinterpret_cast<const char*>(buf.data() + off),
                       static_cast<size_t>(emailLen));
        off += static_cast<size_t>(emailLen);
        e.pwdRetryLeft = readBE32(buf.data() + off);
        off += 4;
        int64_t hi1 = static_cast<uint32_t>(readBE32(buf.data() + off));
        off += 4;
        int64_t lo1 = static_cast<uint32_t>(readBE32(buf.data() + off));
        off += 4;
        e.pwdLockUntil = (hi1 << 32) | lo1;
        e.qRetryLeft = readBE32(buf.data() + off);
        off += 4;
        int64_t hi2 = static_cast<uint32_t>(readBE32(buf.data() + off));
        off += 4;
        int64_t lo2 = static_cast<uint32_t>(readBE32(buf.data() + off));
        off += 4;
        e.qLockUntil = (hi2 << 32) | lo2;
        gEntries[e.systemType] = e;
    }
    ALOGI("Loaded %zu PMS entries from %s", gEntries.size(), gStateFile.c_str());
}

// ============================================================================
// TLV Response Builder & Request Parser
// ============================================================================
struct TlvParam {
    int32_t type = 0;
    std::vector<uint8_t> data;
};

static std::vector<uint8_t> buildResponse(int32_t cmd, int32_t execResult,
                                          const std::vector<TlvParam>& params) {
    std::vector<uint8_t> out;
    appendBE32(out, cmd);
    appendBE32(out, execResult);
    appendBE32(out, static_cast<int32_t>(params.size()));
    for (const auto& p : params) {
        appendBE32(out, p.type);
        appendBE32(out, static_cast<int32_t>(p.data.size()));
        out.insert(out.end(), p.data.begin(), p.data.end());
    }
    return out;
}

static TlvParam makeIntParam(int32_t type, int32_t val) {
    TlvParam p;
    p.type = type;
    appendBE32(p.data, val);
    return p;
}

static TlvParam makeBytesParam(int32_t type, const uint8_t* ptr, size_t len) {
    TlvParam p;
    p.type = type;
    p.data.assign(ptr, ptr + len);
    return p;
}

static TlvParam makeStringParam(int32_t type, const std::string& s) {
    TlvParam p;
    p.type = type;
    p.data.assign(s.begin(), s.end());
    return p;
}

static std::string maskEmail(const std::string& email) {
    size_t at = email.find('@');
    if (at == std::string::npos || at <= 1) return email;
    if (at <= 3) {
        return email.substr(0, 1) + "***" + email.substr(at);
    }
    return email.substr(0, 2) + "***" + email.substr(at - 1);
}

static void parseSecureInfoBuffer(const std::vector<uint8_t>& secBuf, PmsEntry& entry) {
    // Each record packed by PrivacyPasswordController.savePassword / savePasswordWithEmail is:
    //   [BE int32 infoType][BE int32 validLen][32 bytes fixed slot] = 40 bytes.
    // infoType 2 = SHA256(answer), 4 = email[0..31], 10 = email[32..]
    std::string emailPart1, emailPart2;
    size_t off = 0;
    while (off + 8 <= secBuf.size()) {
        int32_t infoType = readBE32(secBuf.data() + off);
        int32_t validLen = readBE32(secBuf.data() + off + 4);
        off += 8;
        size_t slotLen = 32;
        if (off + slotLen > secBuf.size()) {
            slotLen = secBuf.size() - off;
        }
        size_t useLen = (validLen >= 0 && static_cast<size_t>(validLen) <= slotLen)
                                ? static_cast<size_t>(validLen)
                                : slotLen;
        if (infoType == 2 && useLen == kSha256Len) {
            memcpy(entry.answerHash.data(), secBuf.data() + off, kSha256Len);
            entry.hasAnswer = true;
        } else if (infoType == 4) {
            emailPart1.assign(reinterpret_cast<const char*>(secBuf.data() + off), useLen);
        } else if (infoType == 10) {
            emailPart2.assign(reinterpret_cast<const char*>(secBuf.data() + off), useLen);
        }
        off += slotLen;
    }
    if (!emailPart1.empty() || !emailPart2.empty()) {
        entry.email = emailPart1 + emailPart2;
    }
}

static int32_t computeLockSecondsLeft(int64_t& lockUntil, int32_t& retryLeft) {
    if (lockUntil <= 0) return 0;
    int64_t now = nowSeconds();
    if (now >= lockUntil) {
        lockUntil = 0;
        if (retryLeft <= 0) retryLeft = kDefaultMaxRetries;
        return 0;
    }
    int64_t diff = lockUntil - now;
    return static_cast<int32_t>(std::min<int64_t>(diff, 3600));
}

// ============================================================================
// Command Dispatcher
// ============================================================================
static std::vector<uint8_t> handleInvokeCommand(const std::vector<uint8_t>& input) {
    if (input.size() < 12) {
        ALOGW("invoke_command: input too short (%zu bytes)", input.size());
        return {};
    }

    int32_t cmd = readBE32(input.data() + 0);
    int32_t maxRespLen = readBE32(input.data() + 4);
    int32_t paramNum = readBE32(input.data() + 8);
    (void)maxRespLen;

    std::map<int32_t, std::vector<uint8_t>> params;
    size_t off = 12;
    for (int32_t i = 0; i < paramNum && off + 8 <= input.size(); ++i) {
        int32_t pType = readBE32(input.data() + off);
        int32_t pLen = readBE32(input.data() + off + 4);
        off += 8;
        if (pLen < 0 || off + static_cast<size_t>(pLen) > input.size()) {
            ALOGW("invoke_command cmd=%d truncated param %d (len=%d)", cmd, pType, pLen);
            break;
        }
        params[pType].assign(input.begin() + static_cast<ptrdiff_t>(off),
                             input.begin() + static_cast<ptrdiff_t>(off + pLen));
        off += static_cast<size_t>(pLen);
    }

    auto getIntParam = [&](int32_t key, int32_t defVal) -> int32_t {
        auto it = params.find(key);
        if (it != params.end() && it->second.size() >= 4) {
            return readBE32(it->second.data());
        }
        return defVal;
    };

    std::lock_guard<std::mutex> lock(gMutex);
    loadStateLocked();

    int32_t sysType = getIntParam(PMS_TYPE_T, 1);

    switch (cmd) {
        case CE_CMD_PMS_ENROLL: {
            int32_t pwdType = getIntParam(PMS_PWD_TYPE_T, 0);
            auto itPwd = params.find(PMS_PWD_INFO_T);
            if (itPwd == params.end() || itPwd->second.size() != kSha256Len) {
                ALOGE("PMS_ENROLL(sysType=%d): invalid PMS_PWD_INFO_T", sysType);
                return buildResponse(cmd, -1, {});
            }
            PmsEntry entry;
            entry.systemType = sysType;
            entry.enrolled = true;
            entry.pwdType = pwdType;
            memcpy(entry.pwdHash.data(), itPwd->second.data(), kSha256Len);
            fillRandomBytes(entry.handler.data(), kHandlerLen);
            entry.pwdRetryLeft = kDefaultMaxRetries;
            entry.pwdLockUntil = 0;
            entry.qRetryLeft = kDefaultMaxRetries;
            entry.qLockUntil = 0;

            auto itSec = params.find(PMS_SECURE_INFO_BUFFER_T);
            if (itSec != params.end() && !itSec->second.empty()) {
                parseSecureInfoBuffer(itSec->second, entry);
            }

            gEntries[sysType] = entry;
            saveStateLocked();
            ALOGI("PMS_ENROLL(sysType=%d, pwdType=%d, hasAnswer=%d, hasEmail=%d) -> OK", sysType,
                  pwdType, entry.hasAnswer ? 1 : 0, entry.email.empty() ? 0 : 1);
            return buildResponse(cmd, 0,
                                 {makeBytesParam(PMS_HANDLER_T, entry.handler.data(), kHandlerLen)});
        }

        case CE_CMD_PMS_VERIFY: {
            int32_t verifyType = getIntParam(PMS_VERIFY_TYPE_T, 0);
            auto itEntry = gEntries.find(sysType);
            if (itEntry == gEntries.end() || !itEntry->second.enrolled) {
                ALOGW("PMS_VERIFY(sysType=%d, vType=%d): not enrolled", sysType, verifyType);
                return buildResponse(cmd, -1, {});
            }
            PmsEntry& entry = itEntry->second;
            auto itBuf = params.find(PMS_VERIFY_BUFFER_T);

            bool ok = false;
            if (verifyType == PMS_VERIFY_USE_PWD) {
                int32_t lockLeft = computeLockSecondsLeft(entry.pwdLockUntil, entry.pwdRetryLeft);
                if (lockLeft > 0) {
                    ALOGW("PMS_VERIFY(sysType=%d): locked (%ds left)", sysType, lockLeft);
                    return buildResponse(cmd, -1, {});
                }
                if (itBuf != params.end() && itBuf->second.size() == kSha256Len) {
                    uint8_t combined[kSha256Len + kHandlerLen];
                    memcpy(combined, entry.pwdHash.data(), kSha256Len);
                    memcpy(combined + kSha256Len, entry.handler.data(), kHandlerLen);
                    auto expected = Sha256::hash(combined, sizeof(combined));
                    ok = constantTimeEq(expected.data(), itBuf->second.data(), kSha256Len);
                    if (!ok) {
                        // Also allow zero-handler fallback used by getResultBuffer()
                        memset(combined + kSha256Len, 0, kHandlerLen);
                        auto expectedZero = Sha256::hash(combined, sizeof(combined));
                        ok = constantTimeEq(expectedZero.data(), itBuf->second.data(), kSha256Len);
                    }
                }
                if (ok) {
                    entry.pwdRetryLeft = kDefaultMaxRetries;
                    entry.pwdLockUntil = 0;
                } else {
                    if (entry.pwdRetryLeft > 0) entry.pwdRetryLeft--;
                    if (entry.pwdRetryLeft <= 0) {
                        entry.pwdLockUntil = nowSeconds() + kLockoutSeconds;
                    }
                    saveStateLocked();
                    ALOGI("PMS_VERIFY(sysType=%d, PWD) -> MISMATCH (retryLeft=%d)", sysType,
                          entry.pwdRetryLeft);
                    return buildResponse(cmd, -1, {});
                }
            } else if (verifyType == PMS_VERIFY_USE_SECURE_QUESTION) {
                int32_t lockLeft = computeLockSecondsLeft(entry.qLockUntil, entry.qRetryLeft);
                if (lockLeft > 0) {
                    ALOGW("PMS_VERIFY(sysType=%d, Q): locked (%ds left)", sysType, lockLeft);
                    return buildResponse(cmd, -1, {});
                }
                if (entry.hasAnswer && itBuf != params.end() &&
                    itBuf->second.size() == kSha256Len) {
                    ok = constantTimeEq(entry.answerHash.data(), itBuf->second.data(), kSha256Len);
                }
                if (ok) {
                    entry.qRetryLeft = kDefaultMaxRetries;
                    entry.qLockUntil = 0;
                } else {
                    if (entry.qRetryLeft > 0) entry.qRetryLeft--;
                    if (entry.qRetryLeft <= 0) {
                        entry.qLockUntil = nowSeconds() + kLockoutSeconds;
                    }
                    saveStateLocked();
                    ALOGI("PMS_VERIFY(sysType=%d, Q) -> MISMATCH (retryLeft=%d)", sysType,
                          entry.qRetryLeft);
                    return buildResponse(cmd, -1, {});
                }
            } else if (verifyType == PMS_VERIFY_USE_FINGERPRINT ||
                       verifyType == PMS_VERIFY_USE_FACE ||
                       verifyType == PMS_VERIFY_USE_IRIS ||
                       verifyType == PMS_VERIFY_USE_ACCOUNT ||
                       verifyType == PMS_VERIFY_USE_EMAIL ||
                       verifyType == PMS_VERIFY_USE_EMAIL_EX1 ||
                       verifyType == PMS_VERIFY_USE_TOKEN) {
                ok = true;
            }

            if (!ok) {
                ALOGW("PMS_VERIFY(sysType=%d, vType=%d) -> FAIL", sysType, verifyType);
                return buildResponse(cmd, -1, {});
            }

            fillRandomBytes(entry.challenge.data(), kChallengeLen);
            entry.hasChallenge = true;
            saveStateLocked();
            ALOGI("PMS_VERIFY(sysType=%d, vType=%d) -> OK (64B challenge issued)", sysType,
                  verifyType);
            return buildResponse(
                    cmd, 0, {makeBytesParam(PMS_CHALLENGE_T, entry.challenge.data(), kChallengeLen)});
        }

        case CE_CMD_PMS_MODIFY: {
            auto itEntry = gEntries.find(sysType);
            auto itChal = params.find(PMS_CHALLENGE_T);
            auto itBuf = params.find(PMS_INFO_BUFFER_T);
            int32_t infoType = getIntParam(PMS_INFO_TYPE_T, 0);
            int32_t pwdType = getIntParam(PMS_PWD_TYPE_T, 0);

            if (itEntry == gEntries.end() || !itEntry->second.enrolled) {
                ALOGW("PMS_MODIFY(sysType=%d): not enrolled", sysType);
                return buildResponse(cmd, -1, {});
            }
            PmsEntry& entry = itEntry->second;
            if (!entry.hasChallenge || itChal == params.end() ||
                itChal->second.size() != kChallengeLen ||
                !constantTimeEq(entry.challenge.data(), itChal->second.data(), kChallengeLen)) {
                ALOGW("PMS_MODIFY(sysType=%d): invalid challenge", sysType);
                return buildResponse(cmd, -1, {});
            }
            if (itBuf == params.end()) {
                return buildResponse(cmd, -1, {});
            }

            if (infoType == 1) {
                // Modify password
                if (itBuf->second.size() != kSha256Len) return buildResponse(cmd, -1, {});
                if (pwdType > 0) entry.pwdType = pwdType;
                memcpy(entry.pwdHash.data(), itBuf->second.data(), kSha256Len);
                fillRandomBytes(entry.handler.data(), kHandlerLen);
                entry.pwdRetryLeft = kDefaultMaxRetries;
                entry.pwdLockUntil = 0;
            } else if (infoType == 2) {
                // Modify security question answer
                if (itBuf->second.size() != kSha256Len) return buildResponse(cmd, -1, {});
                memcpy(entry.answerHash.data(), itBuf->second.data(), kSha256Len);
                entry.hasAnswer = true;
                entry.qRetryLeft = kDefaultMaxRetries;
                entry.qLockUntil = 0;
            } else if (infoType == 4) {
                // Modify email
                entry.email.assign(reinterpret_cast<const char*>(itBuf->second.data()),
                                   itBuf->second.size());
            } else {
                ALOGW("PMS_MODIFY(sysType=%d): unknown infoType=%d", sysType, infoType);
                return buildResponse(cmd, -1, {});
            }

            saveStateLocked();
            ALOGI("PMS_MODIFY(sysType=%d, infoType=%d, pwdType=%d) -> OK", sysType, infoType,
                  entry.pwdType);
            return buildResponse(cmd, 0,
                                 {makeBytesParam(PMS_HANDLER_T, entry.handler.data(), kHandlerLen)});
        }

        case CE_CMD_PMS_DELETE: {
            auto itEntry = gEntries.find(sysType);
            auto itChal = params.find(PMS_CHALLENGE_T);
            if (itEntry == gEntries.end() || !itEntry->second.enrolled) {
                return buildResponse(cmd, 0, {});
            }
            PmsEntry& entry = itEntry->second;
            if (!entry.hasChallenge || itChal == params.end() ||
                itChal->second.size() != kChallengeLen ||
                !constantTimeEq(entry.challenge.data(), itChal->second.data(), kChallengeLen)) {
                ALOGW("PMS_DELETE(sysType=%d): invalid challenge", sysType);
                return buildResponse(cmd, -1, {});
            }
            gEntries.erase(itEntry);
            saveStateLocked();
            ALOGI("PMS_DELETE(sysType=%d) -> OK", sysType);
            return buildResponse(cmd, 0, {});
        }

        case CE_CMD_PMS_GET_INFO: {
            int32_t hideEmailFlag = getIntParam(PMS_HIDE_EMAIL_T, 1);
            auto itEntry = gEntries.find(sysType);
            std::vector<TlvParam> out;
            if (itEntry == gEntries.end() || !itEntry->second.enrolled) {
                out.push_back(makeIntParam(PMS_PWD_TYPE_T, 0));
                out.push_back(makeIntParam(PMS_PWD_RETRY_COUNT_LEFT_T, kDefaultMaxRetries));
                out.push_back(makeIntParam(PMS_PWD_LOCK_TIME_LEFT_T, 0));
                out.push_back(
                        makeIntParam(PMS_SECURE_QUESTION_RETRY_COUNT_LEFT_T, kDefaultMaxRetries));
                out.push_back(makeIntParam(PMS_SECURE_QUESTION_LOCK_TIME_LEFT_T, 0));
                ALOGI("PMS_GET_INFO(sysType=%d) -> UNENROLLED (pwdType=0)", sysType);
                return buildResponse(cmd, 0, out);
            }
            PmsEntry& entry = itEntry->second;
            int32_t pwdLockLeft = computeLockSecondsLeft(entry.pwdLockUntil, entry.pwdRetryLeft);
            int32_t qLockLeft = computeLockSecondsLeft(entry.qLockUntil, entry.qRetryLeft);

            out.push_back(makeIntParam(PMS_PWD_TYPE_T, entry.pwdType));
            out.push_back(makeBytesParam(PMS_HANDLER_T, entry.handler.data(), kHandlerLen));
            out.push_back(makeIntParam(PMS_PWD_RETRY_COUNT_LEFT_T, entry.pwdRetryLeft));
            out.push_back(makeIntParam(PMS_PWD_LOCK_TIME_LEFT_T, pwdLockLeft));
            if (!entry.email.empty()) {
                std::string emailOut = (hideEmailFlag != 0) ? maskEmail(entry.email) : entry.email;
                out.push_back(makeStringParam(PMS_HIDE_EMAIL_T, emailOut));
            }
            out.push_back(makeIntParam(PMS_SECURE_QUESTION_RETRY_COUNT_LEFT_T, entry.qRetryLeft));
            out.push_back(makeIntParam(PMS_SECURE_QUESTION_LOCK_TIME_LEFT_T, qLockLeft));
            ALOGI("PMS_GET_INFO(sysType=%d) -> pwdType=%d retry=%d lock=%d", sysType, entry.pwdType,
                  entry.pwdRetryLeft, pwdLockLeft);
            return buildResponse(cmd, 0, out);
        }

        case CE_CMD_PMS_REQUEST_ENCRYPT_DATA: {
            auto itData = params.find(PMS_COMMON_BUFFER0_T);
            std::vector<uint8_t> enc;
            if (itData != params.end() && !itData->second.empty()) {
                enc = itData->second;
            } else {
                enc = {'O', 'K'};
            }
            ALOGI("PMS_REQUEST_ENCRYPT_DATA(sysType=%d, len=%zu) -> OK", sysType, enc.size());
            return buildResponse(cmd, 0, {makeBytesParam(PMS_ENC_BUFFER_T, enc.data(), enc.size())});
        }

        case CE_CMD_PMS_RESET_ALL_DATA: {
            gEntries.clear();
            saveStateLocked();
            ALOGI("PMS_RESET_ALL_DATA -> OK");
            return buildResponse(cmd, 0, {});
        }

        case CE_CMD_RPMB_WRITE_CUSTOMIZE_MSG: {
            auto it = params.find(CUSTOMIZE_MSG_WRITE_DATA_T);
            if (it == params.end()) return buildResponse(cmd, -1, {});
            ensureStorageDir();
            int fd = open(gRpmbCustomFile.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
            if (fd < 0) return buildResponse(cmd, -1, {});
            ssize_t w = write(fd, it->second.data(), it->second.size());
            fsync(fd);
            close(fd);
            return buildResponse(cmd, (w == static_cast<ssize_t>(it->second.size())) ? 0 : -1, {});
        }

        case CE_CMD_RPMB_READ_CUSTOMIZE_MSG: {
            std::vector<uint8_t> block(510, 0);
            int fd = open(gRpmbCustomFile.c_str(), O_RDONLY | O_CLOEXEC);
            if (fd >= 0) {
                ssize_t r = read(fd, block.data(), block.size());
                close(fd);
                if (r > 0) block.resize(static_cast<size_t>(r));
            }
            return buildResponse(
                    cmd, 0, {makeBytesParam(CUSTOMIZE_MSG_READ_DATA_T, block.data(), block.size())});
        }

        default: {
            ALOGW("cryptoeng_invoke_command: unsupported cmd=%d (params=%d)", cmd, paramNum);
            return buildResponse(cmd, -1, {});
        }
    }
}

// ============================================================================
// AIDL Binder glue
// ============================================================================
static void writeOkStatus(AParcel* out) {
    AStatus* st = AStatus_newOk();
    AParcel_writeStatusHeader(out, st);
    AStatus_delete(st);
}

static bool readByteArrayStd(const AParcel* in, std::vector<uint8_t>& out) {
    auto alloc = [](void* vecPtr, int32_t len, int8_t** buf) -> bool {
        auto* v = static_cast<std::vector<uint8_t>*>(vecPtr);
        if (len <= 0) {
            v->clear();
            *buf = nullptr;
            return true;
        }
        v->resize(static_cast<size_t>(len));
        *buf = reinterpret_cast<int8_t*>(v->data());
        return true;
    };
    return AParcel_readByteArray(in, &out, alloc) == STATUS_OK;
}

static void* onCreateCryptoeng(void* args) { return args; }
static void onDestroyCryptoeng(void*) {}

static binder_status_t onTransactCryptoeng(
        AIBinder*, transaction_code_t code, const AParcel* in, AParcel* out) {
    switch (code) {
        case kTxCryptoengInvokeCommand: {
            std::vector<uint8_t> req;
            if (!readByteArrayStd(in, req)) {
                ALOGE("Failed to read input byte[]");
                return STATUS_BAD_VALUE;
            }
            std::vector<uint8_t> resp = handleInvokeCommand(req);
            writeOkStatus(out);
            AParcel_writeByteArray(out, reinterpret_cast<const int8_t*>(resp.data()),
                                   static_cast<int32_t>(resp.size()));
            return STATUS_OK;
        }
        case kTxGetInterfaceVersion: {
            writeOkStatus(out);
            AParcel_writeInt32(out, kAidlCryptoengVersion);
            return STATUS_OK;
        }
        case kTxGetInterfaceHash: {
            writeOkStatus(out);
            AParcel_writeString(out, kAidlCryptoengHash,
                                static_cast<int32_t>(strlen(kAidlCryptoengHash)));
            return STATUS_OK;
        }
        default:
            ALOGW("ICryptoeng: unknown tx=%u", code);
            return STATUS_UNKNOWN_TRANSACTION;
    }
}

// ============================================================================
// Self-test exercising full AIDL + PMS ENROLL/GET_INFO/VERIFY/MODIFY/DELETE
// ============================================================================
static std::vector<uint8_t> buildReq(int32_t cmd, const std::vector<TlvParam>& params) {
    std::vector<uint8_t> buf;
    appendBE32(buf, cmd);
    appendBE32(buf, 10000);
    appendBE32(buf, static_cast<int32_t>(params.size()));
    for (const auto& p : params) {
        appendBE32(buf, p.type);
        appendBE32(buf, static_cast<int32_t>(p.data.size()));
        buf.insert(buf.end(), p.data.begin(), p.data.end());
    }
    return buf;
}

static int runSelfTest() {
    printf("[CryptoengAidlBridge v1] Running self-test...\n");
    gStorageDir = "/data/local/tmp/cryptoeng_selftest";
    gStateFile = gStorageDir + "/pms_state_v1.bin";
    gRpmbCustomFile = gStorageDir + "/rpmb_custom.bin";
    unlink(gStateFile.c_str());

    AIBinder_Class* cls = AIBinder_Class_define(
            kICryptoengDescriptor, onCreateCryptoeng, onDestroyCryptoeng, onTransactCryptoeng);
    AIBinder* b = AIBinder_new(cls, nullptr);
    AIBinder_markVintfStability(b);

    auto invoke = [&](const std::vector<uint8_t>& req) -> std::vector<uint8_t> {
        AParcel *in = nullptr, *out = nullptr;
        AStatus* st = nullptr;
        std::vector<uint8_t> resp;
        AIBinder_prepareTransaction(b, &in);
        AParcel_writeByteArray(in, reinterpret_cast<const int8_t*>(req.data()),
                               static_cast<int32_t>(req.size()));
        AIBinder_transact(b, kTxCryptoengInvokeCommand, &in, &out, 0);
        AParcel_readStatusHeader(out, &st);
        readByteArrayStd(out, resp);
        AStatus_delete(st);
        AParcel_delete(out);
        return resp;
    };

    auto parseResp = [](const std::vector<uint8_t>& resp, int32_t& outCmd, int32_t& outRes,
                        std::map<int32_t, std::vector<uint8_t>>& outParams) -> bool {
        outParams.clear();
        if (resp.size() < 12) return false;
        outCmd = readBE32(resp.data() + 0);
        outRes = readBE32(resp.data() + 4);
        int32_t n = readBE32(resp.data() + 8);
        size_t off = 12;
        for (int32_t i = 0; i < n && off + 8 <= resp.size(); ++i) {
            int32_t t = readBE32(resp.data() + off);
            int32_t l = readBE32(resp.data() + off + 4);
            off += 8;
            if (l < 0 || off + static_cast<size_t>(l) > resp.size()) return false;
            outParams[t].assign(resp.begin() + static_cast<ptrdiff_t>(off),
                                resp.begin() + static_cast<ptrdiff_t>(off + l));
            off += static_cast<size_t>(l);
        }
        return true;
    };

    // 1. Version & hash
    AParcel *in = nullptr, *out = nullptr;
    AStatus* st = nullptr;
    int32_t ver = -1;
    AIBinder_prepareTransaction(b, &in);
    AIBinder_transact(b, kTxGetInterfaceVersion, &in, &out, 0);
    AParcel_readStatusHeader(out, &st);
    AParcel_readInt32(out, &ver);
    AStatus_delete(st);
    AParcel_delete(out);

    std::string hash;
    in = nullptr;
    out = nullptr;
    st = nullptr;
    AIBinder_prepareTransaction(b, &in);
    AIBinder_transact(b, kTxGetInterfaceHash, &in, &out, 0);
    AParcel_readStatusHeader(out, &st);
    auto strAlloc = [](void* ptr, int32_t len, char** buf) -> bool {
        auto* s = static_cast<std::string*>(ptr);
        if (len <= 0) {
            s->clear();
            *buf = nullptr;
            return true;
        }
        s->resize(static_cast<size_t>(len - 1));
        *buf = s->data();
        return true;
    };
    AParcel_readString(out, &hash, strAlloc);
    AStatus_delete(st);
    AParcel_delete(out);

    // 2. GET_INFO before enroll -> pwdType == 0
    int32_t rCmd = 0, rRes = -1;
    std::map<int32_t, std::vector<uint8_t>> rp;
    bool ok = parseResp(invoke(buildReq(CE_CMD_PMS_GET_INFO, {makeIntParam(PMS_TYPE_T, 1)})), rCmd,
                        rRes, rp);
    int32_t preType = (rp.count(PMS_PWD_TYPE_T) && rp[PMS_PWD_TYPE_T].size() == 4)
                              ? readBE32(rp[PMS_PWD_TYPE_T].data())
                              : -1;

    // 3. ENROLL password "123456", answer "blue", email "test@example.com"
    const char* pwdStr = "123456";
    const char* ansStr = "blue";
    auto pwdSha = Sha256::hash(reinterpret_cast<const uint8_t*>(pwdStr), strlen(pwdStr));
    auto ansSha = Sha256::hash(reinterpret_cast<const uint8_t*>(ansStr), strlen(ansStr));
    std::vector<uint8_t> secBuf;
    appendBE32(secBuf, 2);
    appendBE32(secBuf, 32);
    secBuf.insert(secBuf.end(), ansSha.begin(), ansSha.end());
    std::string email = "test@example.com";
    appendBE32(secBuf, 4);
    appendBE32(secBuf, static_cast<int32_t>(email.size()));
    secBuf.insert(secBuf.end(), email.begin(), email.end());
    secBuf.resize(secBuf.size() + (32 - email.size()), 0);

    ok = ok && parseResp(invoke(buildReq(CE_CMD_PMS_ENROLL,
                                         {makeIntParam(PMS_TYPE_T, 1),
                                          makeIntParam(PMS_PWD_TYPE_T, 2),
                                          makeBytesParam(PMS_PWD_INFO_T, pwdSha.data(), 32),
                                          makeBytesParam(PMS_SECURE_INFO_BUFFER_T, secBuf.data(),
                                                         secBuf.size())})),
                         rCmd, rRes, rp);
    bool enrollOk = (ok && rCmd == CE_CMD_PMS_ENROLL && rRes == 0 &&
                     rp.count(PMS_HANDLER_T) && rp[PMS_HANDLER_T].size() == 8);
    std::vector<uint8_t> handler = enrollOk ? rp[PMS_HANDLER_T] : std::vector<uint8_t>(8, 0);

    // 4. Reload from disk simulation & GET_INFO -> pwdType == 2, handler matches
    {
        std::lock_guard<std::mutex> lock(gMutex);
        gEntries.clear();
        gStateLoaded = false;
    }
    ok = ok && parseResp(invoke(buildReq(CE_CMD_PMS_GET_INFO,
                                         {makeIntParam(PMS_TYPE_T, 1),
                                          makeIntParam(PMS_HIDE_EMAIL_T, 1)})),
                         rCmd, rRes, rp);
    int32_t postType = (rp.count(PMS_PWD_TYPE_T) && rp[PMS_PWD_TYPE_T].size() == 4)
                               ? readBE32(rp[PMS_PWD_TYPE_T].data())
                               : -1;
    bool persistOk = (ok && rRes == 0 && postType == 2 && rp[PMS_HANDLER_T] == handler);

    // 5. VERIFY wrong password fails; correct password returns 64-byte challenge
    uint8_t badComb[40]{};
    auto badVer = Sha256::hash(badComb, 40);
    parseResp(invoke(buildReq(CE_CMD_PMS_VERIFY,
                              {makeIntParam(PMS_TYPE_T, 1), makeIntParam(PMS_VERIFY_TYPE_T, 1),
                               makeBytesParam(PMS_VERIFY_BUFFER_T, badVer.data(), 32)})),
              rCmd, rRes, rp);
    bool badRejected = (rRes != 0);

    uint8_t goodComb[40];
    memcpy(goodComb, pwdSha.data(), 32);
    memcpy(goodComb + 32, handler.data(), 8);
    auto goodVer = Sha256::hash(goodComb, 40);
    parseResp(invoke(buildReq(CE_CMD_PMS_VERIFY,
                              {makeIntParam(PMS_TYPE_T, 1), makeIntParam(PMS_VERIFY_TYPE_T, 1),
                               makeBytesParam(PMS_VERIFY_BUFFER_T, goodVer.data(), 32)})),
              rCmd, rRes, rp);
    bool goodAccepted = (rRes == 0 && rp.count(PMS_CHALLENGE_T) && rp[PMS_CHALLENGE_T].size() == 64);
    std::vector<uint8_t> challenge =
            goodAccepted ? rp[PMS_CHALLENGE_T] : std::vector<uint8_t>(64, 0);

    // 6. MODIFY password using 64-byte challenge -> new 8-byte handler, then DELETE
    const char* newPwd = "654321";
    auto newPwdSha = Sha256::hash(reinterpret_cast<const uint8_t*>(newPwd), strlen(newPwd));
    parseResp(invoke(buildReq(CE_CMD_PMS_MODIFY,
                              {makeIntParam(PMS_TYPE_T, 1),
                               makeBytesParam(PMS_CHALLENGE_T, challenge.data(), 64),
                               makeIntParam(PMS_PWD_TYPE_T, 1), makeIntParam(PMS_INFO_TYPE_T, 1),
                               makeBytesParam(PMS_INFO_BUFFER_T, newPwdSha.data(), 32)})),
              rCmd, rRes, rp);
    bool modifyOk = (rRes == 0 && rp.count(PMS_HANDLER_T) && rp[PMS_HANDLER_T].size() == 8);

    parseResp(invoke(buildReq(CE_CMD_PMS_DELETE,
                              {makeIntParam(PMS_TYPE_T, 1),
                               makeBytesParam(PMS_CHALLENGE_T, challenge.data(), 64)})),
              rCmd, rRes, rp);
    bool deleteOk = (rRes == 0);

    // Cleanup selftest files
    unlink(gStateFile.c_str());
    unlink(gRpmbCustomFile.c_str());
    rmdir(gStorageDir.c_str());
    AIBinder_decStrong(b);

    printf("  ver=%d hash=%s preType=%d enroll=%d persist=%d badRej=%d goodAcc=%d mod=%d del=%d\n",
           ver, hash.c_str(), preType, enrollOk, persistOk, badRejected, goodAccepted, modifyOk,
           deleteOk);

    return (ver == 1 && hash == kAidlCryptoengHash && preType == 0 && enrollOk && persistOk &&
            badRejected && goodAccepted && modifyOk && deleteOk)
                   ? 0
                   : 1;
}

}  // namespace

int main(int argc, char** argv) {
    if (argc > 1 && strcmp(argv[1], "--self-test") == 0) {
        return runSelfTest();
    }

    BRIDGE_LOG_BOOT("CryptoengAidlBridge v1 starting (ColorOS ICryptoeng V1 software PMS/RPMB TEE, debug prop=%s)...",
                    cos_bridge_log::kDebugPropName);
    ensureStorageDir();

    ABinderProcess_setThreadPoolMaxThreadCount(4);
    ABinderProcess_startThreadPool();

    AIBinder_Class* cls = AIBinder_Class_define(
            kICryptoengDescriptor, onCreateCryptoeng, onDestroyCryptoeng, onTransactCryptoeng);
    AIBinder* binder = AIBinder_new(cls, nullptr);
    AIBinder_markVintfStability(binder);

    binder_status_t st = AServiceManager_addService(binder, kICryptoengInstance);
    if (st != STATUS_OK) {
        ALOGE("AServiceManager_addService(%s) failed: %d", kICryptoengInstance, st);
        return 1;
    }
    BRIDGE_LOG_BOOT("Registered %s successfully!", kICryptoengInstance);
    ABinderProcess_joinThreadPool();
    ALOGE("ABinderProcess_joinThreadPool() exited unexpectedly!");
    return 1;
}
