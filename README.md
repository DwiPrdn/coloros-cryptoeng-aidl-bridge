# ColorOS 17 Cryptoeng AIDL Bridge (`ICryptoeng/default`)

Native **zero-`libc++_shared.so`** C++20 `libbinder_ndk` HAL implementing `vendor.oplus.hardware.cryptoeng.ICryptoeng/default` (**AIDL V1**, hash `765136eb397eb5b85ee1e089d8fec72c15e266b3`) for non-Oplus / MediaTek devices (such as MT6789 `tanzanite`) running SELinux Enforcing.

Replaces missing Oplus TrustZone/TEE Cryptoeng Trusted Application (TA) support so **App Lock (`OplusSafeCenter`)**, **Privacy Password (`PMS`)**, **Private Safe**, **App Encryption**, and **RPMB custom-info storage** persist reliably without TEE communication failures.

---

## Features & Protocol

- **AIDL Service**: `vendor.oplus.hardware.cryptoeng.ICryptoeng/default` (`V1`), binary path `/vendor/odm/bin/hw/vendor.oplus.hardware.cryptoeng@1.0-service`.
- **Full PMS (Password Management Service) TLV Protocol (`4001`–`4007`)**:
  - Supports **Enroll**, **Verify** (challenge generation), **Modify** (with 64-byte challenge verification), **Delete**, **Get Info**, and security question/email recovery metadata.
  - Constant-time SHA-256 verification + random entropy via `/dev/urandom` (with deterministic monotonic fallback if unavailable), retry counters, and lockout backoff timestamps per `systemType` (`1` = Privacy Password, `2` = Screen Lock).
  - Atomic disk persistence (`CEPS` binary store, temp file + `rename`, `0600` permissions) under `/data/vendor_de/0/cryptoeng/`.
- **RPMB Custom Partition Storage (`5011`–`5012`)**: Software-backed persistent RPMB custom record store under `/data/vendor_de/0/cryptoeng/`.
- **Built-in End-to-End `--self-test`**: Exercises interface version, AIDL hash, Enroll, disk reload persistence, wrong-password rejection, challenge-backed Modify, and Delete in one command.
- **SELinux Enforcing Ready**: Includes `hal_cryptoeng_oplus`, `cryptoeng_data_file`, `hal_cryptoeng_service`, `gatekeeperd` binder rules, VINTF manifest, and permission XML.

---

## Repository Layout

```text
coloros-cryptoeng-aidl-bridge/
├── build.sh
├── src/
│   ├── bridge_log.h
│   └── cryptoeng_bridge.cpp
├── vendor/odm/
│   ├── bin/hw/
│   │   └── vendor.oplus.hardware.cryptoeng@1.0-service
│   └── etc/
│       ├── init/
│       │   └── vendor.oplus.hardware.cryptoeng@1.0-service_FDE.rc
│       ├── permissions/
│       │   └── vendor-oplus-hardware-cryptoeng.xml
│       └── vintf/manifest/
│           └── manifest_oplus_cryptoeng.xml
├── config/
│   ├── selinux_enforcing.cil.snippet
│   ├── vendor_file_contexts.snippet
│   ├── vendor_service_contexts.snippet
│   ├── vendor_property_contexts.snippet
│   └── vendor_fs_config.snippet
└── release/
```

---

## Building from Source

```bash
chmod +x build.sh
export NDK_DIR=/path/to/android-ndk-r27c
export BINDER_NDK=/path/to/system/lib64/libbinder_ndk.so
./build.sh
```

`build.sh` builds with `-static-libstdc++ -Wl,--allow-shlib-undefined` and verifies with `llvm-readelf -d` that `libc++_shared.so` is not linked.

---

## Implementation Guide (ROM Kitchen / Port Integration)

### Step 1: Copy Vendor / ODM Files

Copy `vendor/odm/` into your ROM's `/vendor/odm/` (preserving permissions):

- `vendor/odm/bin/hw/vendor.oplus.hardware.cryptoeng@1.0-service` (`0755`, note: even though the filename retains `@1.0-service` for Oplus init/file_contexts compatibility, it registers **AIDL V1** `ICryptoeng/default`)
- `vendor/odm/etc/init/vendor.oplus.hardware.cryptoeng@1.0-service_FDE.rc` (`0644`)
- `vendor/odm/etc/vintf/manifest/manifest_oplus_cryptoeng.xml` (`0644`)
- `vendor/odm/etc/permissions/vendor-oplus-hardware-cryptoeng.xml` (`0644`)

Verify your ROM also includes:
- `/vendor/odm/lib64/vendor.oplus.hardware.cryptoeng-V1-ndk.so`
- `/system/system_ext/framework/vendor.oplus.hardware.cryptoeng-V1.0-java.jar` and `vendor.oplus.hardware.cryptoeng-V1-java.jar` (referenced by `vendor-oplus-hardware-cryptoeng.xml`)

### Step 2: Update `vendor_fs_config`

Append [`config/vendor_fs_config.snippet`](config/vendor_fs_config.snippet) to your ROM kitchen's `config/vendor_fs_config`.

### Step 3: Update SELinux Contexts & Enforcing CIL Policy

1. Append [`config/vendor_file_contexts.snippet`](config/vendor_file_contexts.snippet) to `vendor/etc/selinux/vendor_file_contexts`.
   - Ensure `/data/vendor_de/[0-9]+/cryptoeng(/.*)?` is labeled `u:object_r:cryptoeng_data_file:s0`.
2. Append [`config/vendor_service_contexts.snippet`](config/vendor_service_contexts.snippet) to `vendor/etc/selinux/vendor_service_contexts`.
3. Append [`config/vendor_property_contexts.snippet`](config/vendor_property_contexts.snippet) to `vendor/etc/selinux/vendor_property_contexts`.
4. Merge [`config/selinux_enforcing.cil.snippet`](config/selinux_enforcing.cil.snippet) into `vendor/etc/selinux/vendor_sepolicy.cil` (removing any duplicate type declarations already present in your donor policy) and validate with `secilc`.

---

## Verification & Self-Test

```bash
# 1. Run built-in full cryptoeng PMS workflow self-test
adb shell /vendor/odm/bin/hw/vendor.oplus.hardware.cryptoeng@1.0-service --self-test
# Expected output ends with:
#   ver=1 hash=765136eb397eb5b85ee1e089d8fec72c15e266b3 preType=0 enroll=1 persist=1 badRej=1 goodAcc=1 mod=1 del=1

# 2. Verify binder registration
adb shell service check vendor.oplus.hardware.cryptoeng.ICryptoeng/default

# 3. Verify running process context & storage directory
adb shell "ps -efZ | grep cryptoeng"
adb shell "ls -laZ /data/vendor_de/0/cryptoeng"

# 4. Check logs (enable debug trace if diagnosing App Lock UI flows)
adb logcat -d -s CryptoengAidlBridge
adb shell setprop persist.vendor.cos.bridge.debug 1
```

---

## Troubleshooting

| Symptom | Root Cause | Solution |
|---|---|---|
| Privacy Password / App Lock setup fails with "System error" or hangs | `ICryptoeng/default` service not registered or crashed on startup. | Run `adb shell service check vendor.oplus.hardware.cryptoeng.ICryptoeng/default` and `adb logcat -d -s CryptoengAidlBridge`. Ensure no duplicate stock HIDL `cryptoeng@1.0-service` `.rc` is still trying to spawn or conflict. |
| Privacy Password resets after reboot | `/data/vendor_de/0/cryptoeng` directory missing, wrong UID (`system:system`), or `avc: denied` on `cryptoeng_data_file`. | Check `ls -ldZ /data/vendor_de/0/cryptoeng` (`u:object_r:cryptoeng_data_file:s0`, `0770`, owned by `system:system`). Ensure `on post-fs-data mkdir /data/vendor_de/0/cryptoeng 0770 system system` ran and SELinux snippet allows `hal_cryptoeng_oplus` read/write/create/unlink on `cryptoeng_data_file`. |
| `gatekeeperd` or Settings crashes when verifying privacy lock | Missing `gatekeeperd` -> `hal_cryptoeng_oplus` binder rules in SELinux Enforcing. | Ensure the `; --- Boot14..19 Runtime AVC Fixes (gatekeeperd binder access) ---` lines in [`config/selinux_enforcing.cil.snippet`](config/selinux_enforcing.cil.snippet) are included. |
| `ClassNotFoundException` for `vendor.oplus.hardware.cryptoeng` in Java apps (`SafeCenter`) | Missing permission XML or framework `.jar` files in `system_ext/framework/`. | Confirm `vendor/odm/etc/permissions/vendor-oplus-hardware-cryptoeng.xml` is installed and both `-V1.0-java.jar` & `-V1-java.jar` exist in `/system_ext/framework/`. |
| VINTF / CTS / `lshal` reports version mismatch | `manifest_oplus_cryptoeng.xml` still declares `<hal format="hidl">` uncommented instead of AIDL `version 1`. | Verify only `<hal format="aidl"><name>vendor.oplus.hardware.cryptoeng</name><version>1</version>...` is active in `manifest_oplus_cryptoeng.xml`. |
| `open(/data/vendor_de/0/cryptoeng/...) failed: EACCES` | `hal_cryptoeng_oplus` runs as `user system`, or directory was created by `root` before context/chown took effect. | Remove and let `init` recreate `/data/vendor_de/0/cryptoeng` cleanly at `post-fs-data`, or `chown -R system:system /data/vendor_de/0/cryptoeng && restorecon -RF /data/vendor_de/0/cryptoeng`. |

---

## License

GPL-3.0 — see [LICENSE](LICENSE).
