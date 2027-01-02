#import "LSPatcher.h"
#include <stdarg.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/stat.h>
#include <errno.h>
#include <string.h>

static const uint8_t kHelperHeader[16] = {
    'T','S','3','H','E','L','P','E','R','0','0','0','0','0','0','1'
};

static uint32_t LSRead32(const uint8_t *p, size_t off) {
    return (uint32_t)p[off] | ((uint32_t)p[off+1] << 8) |
           ((uint32_t)p[off+2] << 16) | ((uint32_t)p[off+3] << 24);
}

static void LSWrite16(uint8_t *p, size_t off, uint16_t v) {
    p[off] = (uint8_t)(v & 0xff);
    p[off+1] = (uint8_t)(v >> 8);
}

static BOOL LSInBounds(size_t off, size_t need, size_t len) {
    return off <= len && need <= len - off;
}

typedef struct {
    uint32_t unitOff;      // absolute offset of CSUnit header
    uint32_t dataOff;      // absolute offset of unit data
    uint32_t dataLen;
} LSUnit;

static BOOL LSParseUnit(const uint8_t *p, size_t len, uint32_t off, LSUnit *out) {
    if (!LSInBounds(off, 8, len)) return NO;
    uint32_t size = LSRead32(p, off + 4);
    if (!LSInBounds((size_t)off + 8, size, len)) return NO;
    if (out) {
        out->unitOff = off;
        out->dataOff = off + 8;
        out->dataLen = size;
    }
    return YES;
}

static BOOL LSParseTable(const uint8_t *p, size_t len, uint32_t unitOff,
                         char *nameOut, size_t nameCap, uint32_t *hashmapOffOut) {
    LSUnit u;
    if (!LSParseUnit(p, len, unitOff, &u)) return NO;
    if (u.dataLen < 0x48) return NO;
    if (nameOut && nameCap) {
        size_t n = 0;
        while (n + 1 < nameCap && n < 0x30 && p[u.dataOff + n] != 0) {
            nameOut[n] = (char)p[u.dataOff + n];
            n++;
        }
        nameOut[n] = 0;
    }
    if (hashmapOffOut) *hashmapOffOut = LSRead32(p, u.dataOff + 0x44);
    return YES;
}

typedef void (^LSHashMapBlock)(uint32_t key, uint32_t value, BOOL *stop);

static BOOL LSIterHashMap(const uint8_t *p, size_t len, uint32_t hmOff, LSHashMapBlock block) {
    if (!LSInBounds(hmOff, 4, len)) return NO;
    uint32_t buckets = LSRead32(p, hmOff);
    if (!LSInBounds((size_t)hmOff + 4, (size_t)buckets * 8, len)) return NO;
    BOOL stop = NO;
    for (uint32_t i = 0; i < buckets && !stop; i++) {
        size_t eoff = (size_t)hmOff + 4 + (size_t)i * 8;
        uint32_t count = LSRead32(p, eoff);
        uint32_t itemsOff = LSRead32(p, eoff + 4);
        if (count == 0 || itemsOff == 0xffffffffu) continue;
        if (!LSInBounds(itemsOff, (size_t)count * 8, len)) continue;
        for (uint32_t j = 0; j < count && !stop; j++) {
            size_t poff = (size_t)itemsOff + (size_t)j * 8;
            uint32_t key = LSRead32(p, poff);
            uint32_t val = LSRead32(p, poff + 4);
            if (val == 0xffffffffu) continue;
            block(key, val, &stop);
        }
    }
    return YES;
}

static BOOL LSFindTable(const uint8_t *p, size_t len, const char *wanted, uint32_t *tableUnitOut) {
    // Header: magic "bdsl", version 2, checksum u16 @6, size u32 @0x0c, catalog unit @0x14.
    if (len < 0x64 || memcmp(p, "bdsl", 4) != 0 || p[4] != 2) return NO;
    uint32_t catalogUnit = 0x14;
    char name[0x40];
    uint32_t catalogMap = 0;
    if (!LSParseTable(p, len, catalogUnit, name, sizeof(name), &catalogMap)) return NO;
    if (strcmp(name, "<catalog>") != 0) return NO;
    __block BOOL found = NO;
    LSIterHashMap(p, len, catalogMap, ^(uint32_t key, uint32_t val, BOOL *stop) {
        char tname[0x40];
        uint32_t hm = 0;
        if (LSParseTable(p, len, val, tname, sizeof(tname), &hm) && strcmp(tname, wanted) == 0) {
            if (tableUnitOut) *tableUnitOut = val;
            found = YES;
            *stop = YES;
        }
    });
    return found;
}

static BOOL LSFindStringID(const uint8_t *p, size_t len, uint32_t stringTableUnit,
                           const char *str, uint32_t *sidOut) {
    char tname[0x40];
    uint32_t hm = 0;
    if (!LSParseTable(p, len, stringTableUnit, tname, sizeof(tname), &hm)) return NO;
    size_t slen = strlen(str);
    __block BOOL found = NO;
    LSIterHashMap(p, len, hm, ^(uint32_t key, uint32_t val, BOOL *stop) {
        LSUnit u;
        if (!LSParseUnit(p, len, val, &u)) return;
        if (u.dataLen == slen && memcmp(p + u.dataOff, str, slen) == 0) {
            if (sidOut) *sidOut = key;
            found = YES;
            *stop = YES;
        }
    });
    return found;
}

static BOOL LSCollectBundleAliasIDs(const uint8_t *p, size_t len, uint32_t bundleTableUnit,
                                    uint32_t bundleIDStringID, NSMutableArray<NSNumber *> *aliasIDsOut) {
    char tname[0x40];
    uint32_t hm = 0;
    if (!LSParseTable(p, len, bundleTableUnit, tname, sizeof(tname), &hm)) return NO;
    LSIterHashMap(p, len, hm, ^(uint32_t key, uint32_t val, BOOL *stop) {
        LSUnit u;
        if (!LSParseUnit(p, len, val, &u)) return;
        if (u.dataLen < 0x10) return;
        uint32_t sid = LSRead32(p, u.dataOff + 0x0c);
        if (sid == bundleIDStringID) {
            uint32_t aliasID = LSRead32(p, u.dataOff + 0x00);
            NSNumber *n = @(aliasID);
            if (![aliasIDsOut containsObject:n]) [aliasIDsOut addObject:n];
        }
    });
    return aliasIDsOut.count > 0;
}

static BOOL LSFindAliasData(const uint8_t *p, size_t len, uint32_t aliasTableUnit,
                            uint32_t aliasID, uint32_t *dataOffOut, uint32_t *dataLenOut) {
    char tname[0x40];
    uint32_t hm = 0;
    if (!LSParseTable(p, len, aliasTableUnit, tname, sizeof(tname), &hm)) return NO;
    __block BOOL found = NO;
    LSIterHashMap(p, len, hm, ^(uint32_t key, uint32_t val, BOOL *stop) {
        if (key != aliasID) return;
        LSUnit u;
        if (!LSParseUnit(p, len, val, &u)) return;
        if (dataOffOut) *dataOffOut = u.dataOff;
        if (dataLenOut) *dataLenOut = u.dataLen;
        found = YES;
        *stop = YES;
    });
    return found;
}

static uint32_t LSCRC32(uint32_t init, const uint8_t *data, size_t len) {
    static uint32_t table[256];
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        for (uint32_t i = 0; i < 256; i++) {
            uint32_t c = i;
            for (int k = 0; k < 8; k++) {
                c = (c & 1) ? (0xedb88320u ^ (c >> 1)) : (c >> 1);
            }
            table[i] = c;
        }
    });
    uint32_t crc = init ^ 0xffffffffu;
    for (size_t i = 0; i < len; i++) {
        crc = table[(crc ^ data[i]) & 0xff] ^ (crc >> 8);
    }
    return crc ^ 0xffffffffu;
}

static BOOL LSRecomputeChecksum(uint8_t *p, size_t len) {
    if (len < 0x64) return NO;
    uint32_t size = LSRead32(p, 0x0c);
    if (size < 0x64 || size > len) return NO;
    uint32_t c = LSCRC32(0x6e797267u, p + 0x64, size - 0x64);
    uint16_t sum = (uint16_t)c;
    if (sum <= 2) sum |= 0xe000;
    LSWrite16(p, 6, sum);
    return YES;
}

static void LSLog(NSMutableString *log, NSString *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    NSString *line = [[NSString alloc] initWithFormat:fmt arguments:ap];
    va_end(ap);
    if (log) [log appendFormat:@"%@\n", line];
    NSLog(@"[bootstrap] %@", line);
}

static BOOL LSWriteFile(NSString *path, NSData *data, mode_t mode, NSMutableString *log) {
    const char *p = path.fileSystemRepresentation;
    int fd = open(p, O_WRONLY | O_CREAT | O_TRUNC, mode);
    if (fd < 0 && (errno == EACCES || errno == EPERM)) {
        // If a previous run left a file we cannot open, try replacing it.
        unlink(p);
        fd = open(p, O_WRONLY | O_CREAT | O_TRUNC, mode);
    }
    if (fd < 0) {
        LSLog(log, @"write %@ failed: open errno=%d (%s)", path, errno, strerror(errno));
        return NO;
    }
    const uint8_t *bytes = data.bytes;
    size_t left = data.length;
    while (left > 0) {
        ssize_t w = write(fd, bytes, left);
        if (w <= 0) {
            int e = errno;
            close(fd);
            LSLog(log, @"write %@ failed: errno=%d (%s)", path, e, strerror(e));
            return NO;
        }
        bytes += w;
        left -= (size_t)w;
    }
    fsync(fd);
    close(fd);
    chmod(p, mode);
    return YES;
}

static BOOL LSEnsureFakeBundle(NSString *bundleDir, NSString *appName,
                               NSString *targetBundleID, NSString *helperPayloadPath,
                               NSString *trollStoreTarPath, NSMutableString *log) {
    NSFileManager *fm = [NSFileManager defaultManager];
    NSError *err = nil;
    if (![fm createDirectoryAtPath:bundleDir withIntermediateDirectories:YES attributes:nil error:&err]) {
        LSLog(log, @"createDirectory %@ failed: %@", bundleDir, err);
        return NO;
    }

    NSData *payload = [NSData dataWithContentsOfFile:helperPayloadPath];
    if (!payload) {
        LSLog(log, @"missing helper payload: %@", helperPayloadPath);
        return NO;
    }
    NSData *binary = payload;
    if (payload.length > 16 && memcmp(payload.bytes, kHelperHeader, 16) == 0) {
        binary = [payload subdataWithRange:NSMakeRange(16, payload.length - 16)];
    }
    NSString *binaryPath = [bundleDir stringByAppendingPathComponent:appName];
    if (!LSWriteFile(binaryPath, binary, 0755, log)) {
        LSLog(log, @"failed to write helper binary");
        return NO;
    }

    NSString *info = [NSString stringWithFormat:
        @"<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
         "<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n"
         "<plist version=\"1.0\">\n<dict>\n"
         "<key>CFBundleExecutable</key><string>%@</string>\n"
         "<key>CFBundleIdentifier</key><string>%@</string>\n"
         "<key>CFBundleName</key><string>%@</string>\n"
         "<key>CFBundleDisplayName</key><string>%@</string>\n"
         "<key>CFBundlePackageType</key><string>APPL</string>\n"
         "<key>CFBundleVersion</key><string>822.1.10</string>\n"
         "<key>CFBundleShortVersionString</key><string>26.0</string>\n"
         "<key>MinimumOSVersion</key><string>16.0</string>\n"
         "<key>CFBundleInfoDictionaryVersion</key><string>6.0</string>\n"
         "<key>LSRequiresIPhoneOS</key><true/>\n"
         "<key>UILaunchScreen</key><dict/>\n"
         "</dict>\n</plist>\n",
        appName, targetBundleID, appName, appName];
    NSString *infoPath = [bundleDir stringByAppendingPathComponent:@"Info.plist"];
    if (!LSWriteFile(infoPath, [info dataUsingEncoding:NSUTF8StringEncoding], 0644, log)) {
        LSLog(log, @"failed to write Info.plist");
        return NO;
    }

    if (trollStoreTarPath.length) {
        NSData *tar = [NSData dataWithContentsOfFile:trollStoreTarPath];
        if (!tar) {
            LSLog(log, @"missing TrollStore.tar: %@", trollStoreTarPath);
            return NO;
        }
        NSString *tarPath = [bundleDir stringByAppendingPathComponent:@"TrollStore.tar"];
        if (!LSWriteFile(tarPath, tar, 0644, log)) {
            LSLog(log, @"failed to write TrollStore.tar");
            return NO;
        }
    }
    return YES;
}

static int LSPatchCSStoreData(NSMutableData *mutableData, NSString *targetBundleID,
                              NSString *appName, NSString *helperPayloadPath,
                              NSString *trollStoreTarPath, NSMutableString *log,
                              BOOL *actualPatchedOut, int *recordCountOut) {
    const uint8_t *p = mutableData.bytes;
    size_t len = mutableData.length;
    if (len < 0x64 || memcmp(p, "bdsl", 4) != 0 || p[4] != 2) return 0;

    uint32_t stringTable = 0, bundleTable = 0, aliasTable = 0;
    if (!LSFindTable(p, len, "<string>", &stringTable) ||
        !LSFindTable(p, len, "Bundle", &bundleTable) ||
        !LSFindTable(p, len, "Alias", &aliasTable)) {
        return 0;
    }

    uint32_t sid = 0;
    if (!LSFindStringID(p, len, stringTable, targetBundleID.UTF8String, &sid)) return 0;

    NSMutableArray<NSNumber *> *aliasIDs = [NSMutableArray array];
    if (!LSCollectBundleAliasIDs(p, len, bundleTable, sid, aliasIDs)) return 0;
    if (recordCountOut) *recordCountOut = (int)aliasIDs.count;

    NSString *prefix = @"/private/var/MobileSoftwareUpdate/MobileAsset/AssetsV2/";
    NSString *suffix = [NSString stringWithFormat:@"/%@.app/", appName];
    BOOL anyPatched = NO;
    BOOL anyChanged = NO;
    BOOL anyActual = NO;

    for (NSNumber *aliasNum in aliasIDs) {
        uint32_t aliasID = aliasNum.unsignedIntValue;
        uint32_t dataOff = 0, dataLen = 0;
        if (!LSFindAliasData(p, len, aliasTable, aliasID, &dataOff, &dataLen)) continue;
        if (dataLen == 0 || dataLen > 4096) continue;

        size_t pathLen = dataLen;
        BOOL hadNul = NO;
        if (p[dataOff + dataLen - 1] == 0) {
            hadNul = YES;
            pathLen = dataLen - 1;
        }
        if (pathLen == 0) continue;

        char *oldPath = malloc(pathLen + 1);
        memcpy(oldPath, p + dataOff, pathLen);
        oldPath[pathLen] = 0;
        NSString *oldStr = [NSString stringWithUTF8String:oldPath];
        free(oldPath);
        if (!oldStr) continue;

        // Tips has two Bundle records: the real app record (long path under
        // /private/var/containers/Bundle/Application/.../Tips.app/) and a
        // placeholder record (short /System/Library/AppPlaceholders/Tips.app/).
        // The placeholder record must not count as a successful app redirect.
        BOOL isPlaceholder = [oldStr containsString:@"AppPlaceholders"] || oldStr.length < 60;

        NSString *newStr = nil;
        if ([oldStr hasPrefix:prefix] && [oldStr hasSuffix:suffix]) {
            newStr = oldStr;
        } else {
            NSInteger padLen = (NSInteger)pathLen - (NSInteger)prefix.length - (NSInteger)suffix.length;
            if (padLen < 1) {
                LSLog(log, @"alias %u path too short for Media redirect: %@", aliasID, oldStr);
                continue;
            }
            NSMutableString *s = [NSMutableString stringWithString:prefix];
            for (NSInteger i = 0; i < padLen; i++) [s appendString:@"T"];
            [s appendString:suffix];
            newStr = s;
        }

        NSData *newData = [newStr dataUsingEncoding:NSUTF8StringEncoding];
        if (newData.length != pathLen) {
            LSLog(log, @"alias %u new path length mismatch (%lu vs %zu)", aliasID,
                  (unsigned long)newData.length, pathLen);
            continue;
        }

        NSString *bundleDir = [newStr hasSuffix:@"/"] ? [newStr substringToIndex:newStr.length - 1] : newStr;
        LSLog(log, @"%@ record %u (%@): %@ -> %@", targetBundleID, aliasID,
              isPlaceholder ? @"placeholder" : @"app", oldStr, newStr);
        if (!LSEnsureFakeBundle(bundleDir, appName, targetBundleID,
                                helperPayloadPath, trollStoreTarPath, log)) {
            LSLog(log, @"fake bundle failed: %@", bundleDir);
            continue;
        }

        uint8_t *mp = (uint8_t *)mutableData.mutableBytes;
        if (memcmp(mp + dataOff, newData.bytes, pathLen) != 0) {
            memcpy(mp + dataOff, newData.bytes, pathLen);
            if (hadNul) mp[dataOff + dataLen - 1] = 0;
            anyChanged = YES;
        }
        anyPatched = YES;
        if (!isPlaceholder) anyActual = YES;
    }

    if (!anyPatched) return 0;
    if (anyChanged && !LSRecomputeChecksum(mutableData.mutableBytes, mutableData.length)) {
        LSLog(log, @"failed to recompute csstore checksum");
        return 0;
    }

    if (actualPatchedOut) *actualPatchedOut = anyActual;
    LSLog(log, @"%@ csstore records=%lu checksum %@", targetBundleID,
          (unsigned long)aliasIDs.count, anyChanged ? @"updated" : @"already set");
    return 1;
}

static BOOL LSWriteBackPreservingOwner(NSString *path, NSData *data) {
    int fd = open(path.fileSystemRepresentation, O_WRONLY | O_TRUNC);
    if (fd < 0) {
        NSLog(@"[bootstrap] open %@ for write failed: %s", path, strerror(errno));
        return NO;
    }
    const uint8_t *p = data.bytes;
    size_t left = data.length;
    while (left > 0) {
        ssize_t w = write(fd, p, left);
        if (w <= 0) {
            NSLog(@"[bootstrap] write %@ failed: %s", path, strerror(errno));
            close(fd);
            return NO;
        }
        p += w;
        left -= (size_t)w;
    }
    fsync(fd);
    close(fd);
    return YES;
}

int TSPatchLaunchServices(NSString *targetBundleID,
                          NSString *appName,
                          NSString *helperPayloadPath,
                          NSString *trollStoreTarPath,
                          NSMutableString *log) {
    NSFileManager *fm = [NSFileManager defaultManager];
    NSString *daemonRoot = @"/private/var/mobile/Containers/Data/InternalDaemon";
    NSError *err = nil;
    NSArray<NSString *> *daemonDirs = [fm contentsOfDirectoryAtPath:daemonRoot error:&err];
    if (!daemonDirs) {
        LSLog(log, @"cannot list InternalDaemon: %@", err);
        return -1;
    }

    int patchedFiles = 0;
    BOOL anyActualPatched = NO;
    NSMutableSet<NSString *> *seenPaths = [NSMutableSet set];
    for (NSString *dir in daemonDirs) {
        NSString *caches = [NSString pathWithComponents:@[daemonRoot, dir, @"Library", @"Caches"]];
        NSArray<NSString *> *files = [fm contentsOfDirectoryAtPath:caches error:nil];
        for (NSString *file in files) {
            if (![file hasSuffix:@"-v2.csstore"]) continue;
            if (![file containsString:@"LaunchServices"]) continue;
            NSString *csPath = [caches stringByAppendingPathComponent:file];
            if ([seenPaths containsObject:csPath]) continue;
            [seenPaths addObject:csPath];

            NSData *raw = [NSData dataWithContentsOfFile:csPath];
            if (!raw) continue;
            NSMutableData *mutableData = [raw mutableCopy];
            BOOL actualPatched = NO;
            int recordCount = 0;
            int r = LSPatchCSStoreData(mutableData, targetBundleID, appName,
                                       helperPayloadPath, trollStoreTarPath, log,
                                       &actualPatched, &recordCount);
            if (r == 1) {
                if (!LSWriteBackPreservingOwner(csPath, mutableData)) {
                    LSLog(log, @"write back failed: %@", csPath);
                    continue;
                }
                patchedFiles++;
                if (actualPatched) anyActualPatched = YES;
                LSLog(log, @"patched csstore (%d records): %@", recordCount, csPath);
            }
        }
    }
    if (patchedFiles == 0) {
        LSLog(log, @"no LaunchServices csstore containing %@ was found/patched", targetBundleID);
        return -1;
    }
    if (!anyActualPatched) {
        LSLog(log, @"only placeholder record(s) patched; actual %@ app record was not found", targetBundleID);
        return -1;
    }
    return patchedFiles;
}
