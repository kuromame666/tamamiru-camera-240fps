/* Synthetic-only file-based keychain reference query. Never exports data. */
#include <CoreFoundation/CoreFoundation.h>
#include <Security/Security.h>
#include <stdio.h>

static int members(SecKeychainRef keychain, CFStringRef klass,
                   CFStringRef keyclass, CFTypeID type) {
    const void *refs[] = { keychain };
    CFArrayRef search = CFArrayCreate(NULL, refs, 1, &kCFTypeArrayCallBacks);
    if (!search) return -1;
    const void *keys[] = { kSecClass, kSecMatchSearchList, kSecMatchLimit,
                          kSecReturnRef, kSecAttrKeyClass };
    const void *values[] = { klass, search, kSecMatchLimitAll, kCFBooleanTrue,
                            keyclass };
    CFDictionaryRef query = CFDictionaryCreate(NULL, keys, values,
        keyclass ? 5 : 4, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
    CFRelease(search);
    if (!query) return -1;
    CFTypeRef result = NULL;
    OSStatus status = SecItemCopyMatching(query, &result);
    CFRelease(query);
    if (status == errSecItemNotFound && result == NULL) return 0;
    int answer = -1;
    if (status == errSecSuccess && result && CFGetTypeID(result) == CFArrayGetTypeID()) {
        CFArrayRef array = (CFArrayRef)result;
        CFIndex count = CFArrayGetCount(array);
        if (count > 0) {
            answer = 1;
            for (CFIndex i = 0; i < count; ++i) {
                const void *item = CFArrayGetValueAtIndex(array, i);
                if (!item || CFGetTypeID(item) != type) { answer = -1; break; }
            }
        }
    }
    if (result) CFRelease(result);
    return answer;
}

int main(int argc, char **argv) {
    SecKeychainRef keychain = NULL;
    if (argc != 2 || SecKeychainOpen(argv[1], &keychain) != errSecSuccess || !keychain) {
        if (keychain) CFRelease(keychain);
        puts("KEYCHAIN_QUERY_UNCONFIRMED"); return 2;
    }
    SecKeychainStatus flags = 0;
    if (SecKeychainGetStatus(keychain, &flags) != errSecSuccess || (!(flags & kSecUnlockStateStatus) || !(flags & kSecReadPermStatus))) {
        CFRelease(keychain); puts("KEYCHAIN_QUERY_UNCONFIRMED"); return 2;
    }
    int key = members(keychain, kSecClassKey, NULL, SecKeyGetTypeID());
    int priv = members(keychain, kSecClassKey, kSecAttrKeyClassPrivate, SecKeyGetTypeID());
    int cert = members(keychain, kSecClassCertificate, NULL, SecCertificateGetTypeID());
    int identity = members(keychain, kSecClassIdentity, NULL, SecIdentityGetTypeID());
    CFRelease(keychain);
    if (key < 0 || priv < 0 || cert < 0 || identity < 0) {
        puts("KEYCHAIN_QUERY_UNCONFIRMED"); return 2;
    }
    if (!key && !priv && !cert && !identity) { puts("KEYCHAIN_EMPTY"); return 0; }
    if (key && priv && cert && identity) { puts("KEYCHAIN_DUMMY_PRESENT"); return 0; }
    puts("KEYCHAIN_PARTIAL"); return 2;
}
