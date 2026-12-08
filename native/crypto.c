/* The operations of the crypto package, done with OpenSSL's libcrypto.
 *
 * Every operation reads its inputs laid one after another in one buffer
 * and writes into a buffer of the size the caller expects. It returns 0
 * on success, 1 for an input of the wrong shape, 2 when authentication or
 * a signature check fails, and 3 when the library fails. */

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/ec.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/kdf.h>
#include <openssl/sha.h>
#include <openssl/obj_mac.h>
#include <openssl/param_build.h>
#include <openssl/params.h>
#include <openssl/rand.h>

#include "foundation/library.h"

enum {
    CRYPTO_OK = 0,
    CRYPTO_INVALID = 1,
    CRYPTO_REFUSED = 2,
    CRYPTO_FAILED = 3
};

enum {
    CRYPTO_SEAL = 1,
    CRYPTO_OPEN = 2,
    CRYPTO_SEAL_X = 3,
    CRYPTO_OPEN_X = 4,
    CRYPTO_ARGON2ID = 5,
    CRYPTO_AES_CBC_ENCRYPT = 6,
    CRYPTO_AES_CBC_DECRYPT = 7,
    CRYPTO_P256_GENERATE = 8,
    CRYPTO_P256_PUBLIC = 9,
    CRYPTO_P256_SIGN = 10,
    CRYPTO_P256_VERIFY = 11,
    CRYPTO_P256_AGREE = 12,
    CRYPTO_P256_CHECK = 13,
    CRYPTO_SEAL_GCM = 14,
    CRYPTO_OPEN_GCM = 15,
    CRYPTO_ED25519_PUBLIC = 16,
    CRYPTO_ED25519_SIGN = 17,
    CRYPTO_ED25519_VERIFY = 18,
    CRYPTO_X25519_GENERATE = 19,
    CRYPTO_X25519_PUBLIC = 20,
    CRYPTO_X25519_AGREE = 21,
    CRYPTO_HMAC_SHA1 = 22,
    CRYPTO_SHA1 = 23,
    CRYPTO_AES_CTR = 24,
    CRYPTO_MD5 = 25
};

#define CRYPTO_KEY 32
#define CRYPTO_NONCE 12
#define CRYPTO_NONCE_X 24
#define CRYPTO_TAG 16
#define CRYPTO_SCALAR 32
#define CRYPTO_POINT 65

uint8_t *crypto_buffer(uint64_t size) {
    uint8_t *buffer = fdn_alloc(size > 0 ? (size_t)size : 1);
    memset(buffer, 0, size > 0 ? (size_t)size : 1);
    return buffer;
}

void crypto_release(uint8_t *buffer, uint64_t size) {
    OPENSSL_cleanse(buffer, size > 0 ? (size_t)size : 1);
    fdn_dealloc(buffer);
}

static uint32_t crypto_rotate(uint32_t value, int count) {
    return (value << count) | (value >> (32 - count));
}

static uint32_t crypto_little(const uint8_t *data) {
    return (uint32_t)data[0] | (uint32_t)data[1] << 8 | (uint32_t)data[2] << 16 |
           (uint32_t)data[3] << 24;
}

static void crypto_put_little(uint8_t *data, uint32_t value) {
    data[0] = (uint8_t)value;
    data[1] = (uint8_t)(value >> 8);
    data[2] = (uint8_t)(value >> 16);
    data[3] = (uint8_t)(value >> 24);
}

#define CRYPTO_QUARTER(a, b, c, d)            \
    do {                                      \
        a += b; d ^= a; d = crypto_rotate(d, 16); \
        c += d; b ^= c; b = crypto_rotate(b, 12); \
        a += b; d ^= a; d = crypto_rotate(d, 8);  \
        c += d; b ^= c; b = crypto_rotate(b, 7);  \
    } while (0)

/* HChaCha20 of draft-irtf-cfrg-xchacha: turns a key and the first 16
 * bytes of an extended nonce into the key the rest of the nonce is used
 * with. OpenSSL has no extended-nonce variant of ChaCha20-Poly1305. */
static void crypto_hchacha(const uint8_t *key, const uint8_t *nonce, uint8_t *out) {
    uint32_t state[16];
    int index;
    state[0] = 0x61707865;
    state[1] = 0x3320646e;
    state[2] = 0x79622d32;
    state[3] = 0x6b206574;
    for (index = 0; index < 8; index++) {
        state[4 + index] = crypto_little(key + 4 * index);
    }
    for (index = 0; index < 4; index++) {
        state[12 + index] = crypto_little(nonce + 4 * index);
    }
    for (index = 0; index < 10; index++) {
        CRYPTO_QUARTER(state[0], state[4], state[8], state[12]);
        CRYPTO_QUARTER(state[1], state[5], state[9], state[13]);
        CRYPTO_QUARTER(state[2], state[6], state[10], state[14]);
        CRYPTO_QUARTER(state[3], state[7], state[11], state[15]);
        CRYPTO_QUARTER(state[0], state[5], state[10], state[15]);
        CRYPTO_QUARTER(state[1], state[6], state[11], state[12]);
        CRYPTO_QUARTER(state[2], state[7], state[8], state[13]);
        CRYPTO_QUARTER(state[3], state[4], state[9], state[14]);
    }
    for (index = 0; index < 4; index++) {
        crypto_put_little(out + 4 * index, state[index]);
        crypto_put_little(out + 16 + 4 * index, state[12 + index]);
    }
    OPENSSL_cleanse(state, sizeof(state));
}

/* ChaCha20-Poly1305 of RFC 8439. Sealing writes the ciphertext followed
 * by the tag; opening takes them the same way. */
static int crypto_aead(const EVP_CIPHER *cipher, int sealing, const uint8_t *key,
                       const uint8_t *nonce, const uint8_t *data, uint64_t size,
                       const uint8_t *extra, uint64_t extraSize, uint8_t *out,
                       uint64_t outSize) {
    EVP_CIPHER_CTX *context;
    uint64_t plain = sealing ? size : size - CRYPTO_TAG;
    int written = 0;
    int result = CRYPTO_FAILED;
    if (!sealing && size < CRYPTO_TAG) return CRYPTO_INVALID;
    if (outSize != (sealing ? size + CRYPTO_TAG : plain)) return CRYPTO_INVALID;
    if (plain > INT32_MAX || extraSize > INT32_MAX) return CRYPTO_INVALID;
    context = EVP_CIPHER_CTX_new();
    if (context == NULL) return CRYPTO_FAILED;
    if (EVP_CipherInit_ex(context, cipher, NULL, key, nonce, sealing) != 1) {
        goto done;
    }
    if (!sealing &&
        EVP_CIPHER_CTX_ctrl(context, EVP_CTRL_AEAD_SET_TAG, CRYPTO_TAG,
                            (void *)(data + plain)) != 1) {
        goto done;
    }
    if (extraSize > 0 &&
        EVP_CipherUpdate(context, NULL, &written, extra, (int)extraSize) != 1) {
        goto done;
    }
    if (plain > 0 && EVP_CipherUpdate(context, out, &written, data, (int)plain) != 1) {
        goto done;
    }
    if (EVP_CipherFinal_ex(context, out + plain, &written) != 1) {
        result = sealing ? CRYPTO_FAILED : CRYPTO_REFUSED;
        goto done;
    }
    if (sealing &&
        EVP_CIPHER_CTX_ctrl(context, EVP_CTRL_AEAD_GET_TAG, CRYPTO_TAG, out + plain) != 1) {
        goto done;
    }
    result = CRYPTO_OK;
done:
    EVP_CIPHER_CTX_free(context);
    if (result != CRYPTO_OK) OPENSSL_cleanse(out, outSize);
    return result;
}

/* The extended-nonce variant: the key is derived from the first 16 bytes
 * of the 24-byte nonce, which leave the last 8 behind four zero bytes. */
static int crypto_aead_x(int sealing, const uint8_t *key, const uint8_t *nonce,
                         const uint8_t *data, uint64_t size, const uint8_t *extra,
                         uint64_t extraSize, uint8_t *out, uint64_t outSize) {
    uint8_t derived[CRYPTO_KEY];
    uint8_t short_nonce[CRYPTO_NONCE];
    int result;
    crypto_hchacha(key, nonce, derived);
    memset(short_nonce, 0, 4);
    memcpy(short_nonce + 4, nonce + 16, 8);
    result = crypto_aead(EVP_chacha20_poly1305(), sealing, derived, short_nonce, data, size,
                         extra, extraSize, out, outSize);
    OPENSSL_cleanse(derived, sizeof(derived));
    return result;
}

/* Argon2id of RFC 9106; the lanes are worked one after another, which
 * changes the time it takes but not the key. */
static int crypto_argon2id(const uint8_t *secret, uint64_t secretSize, const uint8_t *salt,
                           uint64_t saltSize, uint32_t passes, uint32_t memory,
                           uint32_t lanes, uint8_t *out, uint64_t outSize) {
    EVP_KDF *method;
    EVP_KDF_CTX *context;
    OSSL_PARAM parameters[7];
    uint32_t threads = 1;
    uint8_t none = 0;
    int result = CRYPTO_FAILED;
    if (passes == 0 || lanes == 0 || outSize < 4 || saltSize < 8) return CRYPTO_INVALID;
    method = EVP_KDF_fetch(NULL, "ARGON2ID", NULL);
    if (method == NULL) return CRYPTO_FAILED;
    context = EVP_KDF_CTX_new(method);
    EVP_KDF_free(method);
    if (context == NULL) return CRYPTO_FAILED;
    parameters[0] = OSSL_PARAM_construct_octet_string(
        OSSL_KDF_PARAM_PASSWORD, secretSize > 0 ? (void *)secret : &none, (size_t)secretSize);
    parameters[1] =
        OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_SALT, (void *)salt, (size_t)saltSize);
    parameters[2] = OSSL_PARAM_construct_uint32(OSSL_KDF_PARAM_ITER, &passes);
    parameters[3] = OSSL_PARAM_construct_uint32(OSSL_KDF_PARAM_ARGON2_MEMCOST, &memory);
    parameters[4] = OSSL_PARAM_construct_uint32(OSSL_KDF_PARAM_ARGON2_LANES, &lanes);
    parameters[5] = OSSL_PARAM_construct_uint32(OSSL_KDF_PARAM_THREADS, &threads);
    parameters[6] = OSSL_PARAM_construct_end();
    if (EVP_KDF_derive(context, out, (size_t)outSize, parameters) == 1) result = CRYPTO_OK;
    EVP_KDF_CTX_free(context);
    return result;
}

/* AES in CBC mode without padding, with a 128, 192 or 256 bit key. */
static int crypto_aes_cbc(int encrypting, const uint8_t *key, uint64_t keySize,
                          const uint8_t *iv, const uint8_t *data, uint64_t size,
                          uint8_t *out, uint64_t outSize) {
    const EVP_CIPHER *cipher;
    EVP_CIPHER_CTX *context;
    int written = 0;
    int result = CRYPTO_FAILED;
    if (keySize == 16) {
        cipher = EVP_aes_128_cbc();
    } else if (keySize == 24) {
        cipher = EVP_aes_192_cbc();
    } else if (keySize == 32) {
        cipher = EVP_aes_256_cbc();
    } else {
        return CRYPTO_INVALID;
    }
    if (size % 16 != 0 || outSize != size || size > INT32_MAX) return CRYPTO_INVALID;
    if (size == 0) return CRYPTO_OK;
    context = EVP_CIPHER_CTX_new();
    if (context == NULL) return CRYPTO_FAILED;
    if (EVP_CipherInit_ex(context, cipher, NULL, key, iv, encrypting) == 1 &&
        EVP_CIPHER_CTX_set_padding(context, 0) == 1 &&
        EVP_CipherUpdate(context, out, &written, data, (int)size) == 1 &&
        EVP_CipherFinal_ex(context, out + written, &written) == 1) {
        result = CRYPTO_OK;
    }
    EVP_CIPHER_CTX_free(context);
    return result;
}

/* AES in counter mode, the whole 16-byte block counting up from `iv`. */
static int crypto_aes_ctr(const uint8_t *key, uint64_t keySize, const uint8_t *iv,
                          const uint8_t *data, uint64_t size, uint8_t *out,
                          uint64_t outSize) {
    const EVP_CIPHER *cipher;
    EVP_CIPHER_CTX *context;
    int written = 0;
    int result = CRYPTO_FAILED;
    if (keySize == 16) {
        cipher = EVP_aes_128_ctr();
    } else if (keySize == 24) {
        cipher = EVP_aes_192_ctr();
    } else if (keySize == 32) {
        cipher = EVP_aes_256_ctr();
    } else {
        return CRYPTO_INVALID;
    }
    if (outSize != size || size > INT32_MAX) return CRYPTO_INVALID;
    if (size == 0) return CRYPTO_OK;
    context = EVP_CIPHER_CTX_new();
    if (context == NULL) return CRYPTO_FAILED;
    if (EVP_EncryptInit_ex(context, cipher, NULL, key, iv) == 1 &&
        EVP_EncryptUpdate(context, out, &written, data, (int)size) == 1 &&
        EVP_EncryptFinal_ex(context, out + written, &written) == 1) {
        result = CRYPTO_OK;
    }
    EVP_CIPHER_CTX_free(context);
    return result;
}

/* Computes the uncompressed public point of a P-256 scalar, refusing a
 * scalar of zero or one not below the order of the curve. */
static int crypto_point_of(const uint8_t *scalar, uint8_t *point) {
    EC_GROUP *group = EC_GROUP_new_by_curve_name(NID_X9_62_prime256v1);
    EC_POINT *public_point = NULL;
    BIGNUM *secret = NULL;
    int result = CRYPTO_FAILED;
    if (group == NULL) return CRYPTO_FAILED;
    secret = BN_bin2bn(scalar, CRYPTO_SCALAR, NULL);
    public_point = EC_POINT_new(group);
    if (secret == NULL || public_point == NULL) goto done;
    if (BN_is_zero(secret) || BN_cmp(secret, EC_GROUP_get0_order(group)) >= 0) {
        result = CRYPTO_INVALID;
        goto done;
    }
    if (EC_POINT_mul(group, public_point, secret, NULL, NULL, NULL) != 1) goto done;
    if (EC_POINT_point2oct(group, public_point, POINT_CONVERSION_UNCOMPRESSED, point,
                           CRYPTO_POINT, NULL) != CRYPTO_POINT) {
        goto done;
    }
    result = CRYPTO_OK;
done:
    BN_clear_free(secret);
    EC_POINT_free(public_point);
    EC_GROUP_free(group);
    return result;
}

/* Makes a P-256 key of OpenSSL from a public point and, when given, the
 * scalar it belongs to. A point that is not on the curve is refused. */
static int crypto_key_of(const uint8_t *scalar, const uint8_t *point, EVP_PKEY **key) {
    OSSL_PARAM_BLD *builder = OSSL_PARAM_BLD_new();
    OSSL_PARAM *parameters = NULL;
    EVP_PKEY_CTX *context = NULL;
    BIGNUM *secret = NULL;
    int result = CRYPTO_FAILED;
    *key = NULL;
    if (builder == NULL) return CRYPTO_FAILED;
    if (OSSL_PARAM_BLD_push_utf8_string(builder, OSSL_PKEY_PARAM_GROUP_NAME, "prime256v1", 0) !=
            1 ||
        OSSL_PARAM_BLD_push_octet_string(builder, OSSL_PKEY_PARAM_PUB_KEY, point,
                                         CRYPTO_POINT) != 1) {
        goto done;
    }
    if (scalar != NULL) {
        secret = BN_secure_new();
        if (secret == NULL || BN_bin2bn(scalar, CRYPTO_SCALAR, secret) == NULL) goto done;
        if (OSSL_PARAM_BLD_push_BN(builder, OSSL_PKEY_PARAM_PRIV_KEY, secret) != 1) goto done;
    }
    parameters = OSSL_PARAM_BLD_to_param(builder);
    context = EVP_PKEY_CTX_new_from_name(NULL, "EC", NULL);
    if (parameters == NULL || context == NULL || EVP_PKEY_fromdata_init(context) != 1) goto done;
    if (EVP_PKEY_fromdata(context, key,
                          scalar != NULL ? EVP_PKEY_KEYPAIR : EVP_PKEY_PUBLIC_KEY,
                          parameters) != 1) {
        result = CRYPTO_INVALID;
        goto done;
    }
    result = CRYPTO_OK;
done:
    EVP_PKEY_CTX_free(context);
    OSSL_PARAM_free(parameters);
    OSSL_PARAM_BLD_free(builder);
    BN_clear_free(secret);
    return result;
}

static int crypto_key_from_scalar(const uint8_t *scalar, EVP_PKEY **key) {
    uint8_t point[CRYPTO_POINT];
    int result = crypto_point_of(scalar, point);
    if (result != CRYPTO_OK) return result;
    return crypto_key_of(scalar, point, key);
}

/* Checks that a point is an uncompressed point of P-256. */
static int crypto_check_point(const uint8_t *point) {
    EC_GROUP *group;
    EC_POINT *checked;
    int result = CRYPTO_INVALID;
    if (point[0] != 4) return CRYPTO_INVALID;
    group = EC_GROUP_new_by_curve_name(NID_X9_62_prime256v1);
    if (group == NULL) return CRYPTO_FAILED;
    checked = EC_POINT_new(group);
    if (checked != NULL && EC_POINT_oct2point(group, checked, point, CRYPTO_POINT, NULL) == 1 &&
        EC_POINT_is_at_infinity(group, checked) == 0 &&
        EC_POINT_is_on_curve(group, checked, NULL) == 1) {
        result = CRYPTO_OK;
    }
    EC_POINT_free(checked);
    EC_GROUP_free(group);
    return result;
}

/* Makes a new P-256 scalar and its public point. */
static int crypto_generate(uint8_t *out) {
    int attempts;
    for (attempts = 0; attempts < 16; attempts++) {
        int result;
        if (RAND_priv_bytes(out, CRYPTO_SCALAR) != 1) return CRYPTO_FAILED;
        result = crypto_point_of(out, out + CRYPTO_SCALAR);
        if (result == CRYPTO_OK) return CRYPTO_OK;
        if (result != CRYPTO_INVALID) return result;
    }
    return CRYPTO_FAILED;
}

/* Signs a digest with ECDSA and writes r and s, 32 bytes each. A digest
 * longer than 32 bytes is cut to its leftmost 256 bits, as FIPS 186 says. */
static int crypto_sign(const uint8_t *scalar, const uint8_t *digest, uint64_t size,
                       uint8_t *out) {
    EVP_PKEY *key = NULL;
    EVP_PKEY_CTX *context = NULL;
    ECDSA_SIG *signature = NULL;
    unsigned char encoded[80];
    const unsigned char *reading = encoded;
    const BIGNUM *r;
    const BIGNUM *s;
    size_t length = sizeof(encoded);
    int result = crypto_key_from_scalar(scalar, &key);
    if (result != CRYPTO_OK) return result;
    result = CRYPTO_FAILED;
    context = EVP_PKEY_CTX_new_from_pkey(NULL, key, NULL);
    if (context == NULL || EVP_PKEY_sign_init(context) != 1) goto done;
    if (EVP_PKEY_sign(context, encoded, &length, digest, (size_t)size) != 1) goto done;
    signature = d2i_ECDSA_SIG(NULL, &reading, (long)length);
    if (signature == NULL) goto done;
    ECDSA_SIG_get0(signature, &r, &s);
    if (BN_bn2binpad(r, out, 32) != 32 || BN_bn2binpad(s, out + 32, 32) != 32) goto done;
    result = CRYPTO_OK;
done:
    ECDSA_SIG_free(signature);
    EVP_PKEY_CTX_free(context);
    EVP_PKEY_free(key);
    return result;
}

/* Checks an ECDSA signature given as r and s, 32 bytes each. */
static int crypto_verify(const uint8_t *point, const uint8_t *parts, const uint8_t *digest,
                         uint64_t size) {
    EVP_PKEY *key = NULL;
    EVP_PKEY_CTX *context = NULL;
    ECDSA_SIG *signature = ECDSA_SIG_new();
    BIGNUM *r = BN_bin2bn(parts, 32, NULL);
    BIGNUM *s = BN_bin2bn(parts + 32, 32, NULL);
    unsigned char *encoded = NULL;
    int length;
    int result = CRYPTO_FAILED;
    if (signature == NULL || r == NULL || s == NULL) goto done;
    if (ECDSA_SIG_set0(signature, r, s) != 1) goto done;
    r = NULL;
    s = NULL;
    length = i2d_ECDSA_SIG(signature, &encoded);
    if (length <= 0) goto done;
    result = crypto_key_of(NULL, point, &key);
    if (result != CRYPTO_OK) goto done;
    result = CRYPTO_FAILED;
    context = EVP_PKEY_CTX_new_from_pkey(NULL, key, NULL);
    if (context == NULL || EVP_PKEY_verify_init(context) != 1) goto done;
    result = EVP_PKEY_verify(context, encoded, (size_t)length, digest, (size_t)size) == 1
                 ? CRYPTO_OK
                 : CRYPTO_REFUSED;
done:
    OPENSSL_free(encoded);
    BN_free(r);
    BN_free(s);
    ECDSA_SIG_free(signature);
    EVP_PKEY_CTX_free(context);
    EVP_PKEY_free(key);
    return result;
}

/* Elliptic-curve Diffie-Hellman on P-256; writes the x coordinate of the
 * shared point. */
static int crypto_agree(const uint8_t *scalar, const uint8_t *point, uint8_t *out) {
    EVP_PKEY *own_key = NULL;
    EVP_PKEY *peer = NULL;
    EVP_PKEY_CTX *context = NULL;
    size_t length = CRYPTO_SCALAR;
    int result = crypto_check_point(point);
    if (result != CRYPTO_OK) return result;
    result = crypto_key_from_scalar(scalar, &own_key);
    if (result != CRYPTO_OK) return result;
    result = crypto_key_of(NULL, point, &peer);
    if (result != CRYPTO_OK) goto done;
    result = CRYPTO_FAILED;
    context = EVP_PKEY_CTX_new_from_pkey(NULL, own_key, NULL);
    if (context == NULL || EVP_PKEY_derive_init(context) != 1 ||
        EVP_PKEY_derive_set_peer(context, peer) != 1) {
        goto done;
    }
    if (EVP_PKEY_derive(context, out, &length) != 1 || length != CRYPTO_SCALAR) goto done;
    result = CRYPTO_OK;
done:
    EVP_PKEY_CTX_free(context);
    EVP_PKEY_free(peer);
    EVP_PKEY_free(own_key);
    return result;
}

/* Writes the public key of a raw Ed25519 seed or X25519 private key. */
static int crypto_raw_public(int type, const uint8_t *secret, uint8_t *out) {
    size_t length = CRYPTO_SCALAR;
    EVP_PKEY *key = EVP_PKEY_new_raw_private_key(type, NULL, secret, CRYPTO_SCALAR);
    int result = CRYPTO_FAILED;
    if (key == NULL) return CRYPTO_FAILED;
    if (EVP_PKEY_get_raw_public_key(key, out, &length) == 1 && length == CRYPTO_SCALAR) {
        result = CRYPTO_OK;
    }
    EVP_PKEY_free(key);
    return result;
}

/* Signs a message with the Ed25519 key of a seed (RFC 8032, pure). */
static int crypto_ed25519_sign(const uint8_t *seed, const uint8_t *message, uint64_t size,
                               uint8_t *out) {
    size_t length = 64;
    EVP_MD_CTX *context = EVP_MD_CTX_new();
    EVP_PKEY *key = EVP_PKEY_new_raw_private_key(EVP_PKEY_ED25519, NULL, seed, CRYPTO_SCALAR);
    int result = CRYPTO_FAILED;
    if (context == NULL || key == NULL) goto done;
    if (EVP_DigestSignInit(context, NULL, NULL, NULL, key) != 1) goto done;
    if (EVP_DigestSign(context, out, &length, message, (size_t)size) != 1 || length != 64) {
        goto done;
    }
    result = CRYPTO_OK;
done:
    EVP_MD_CTX_free(context);
    EVP_PKEY_free(key);
    return result;
}

/* Checks an Ed25519 signature over a message. */
static int crypto_ed25519_verify(const uint8_t *public_key, const uint8_t *signature,
                                 const uint8_t *message, uint64_t size) {
    EVP_MD_CTX *context = EVP_MD_CTX_new();
    EVP_PKEY *key =
        EVP_PKEY_new_raw_public_key(EVP_PKEY_ED25519, NULL, public_key, CRYPTO_SCALAR);
    int result = CRYPTO_REFUSED;
    if (context == NULL) {
        result = CRYPTO_FAILED;
        goto done;
    }
    if (key == NULL) goto done;
    if (EVP_DigestVerifyInit(context, NULL, NULL, NULL, key) != 1) goto done;
    if (EVP_DigestVerify(context, signature, 64, message, (size_t)size) == 1) {
        result = CRYPTO_OK;
    }
done:
    EVP_MD_CTX_free(context);
    EVP_PKEY_free(key);
    return result;
}

/* X25519 (RFC 7748). A peer key that gives the all-zero secret, a point of
 * low order, is refused. */
static int crypto_x25519_agree(const uint8_t *secret, const uint8_t *peer_key, uint8_t *out) {
    static const uint8_t zero[CRYPTO_SCALAR];
    size_t length = CRYPTO_SCALAR;
    EVP_PKEY *own_key =
        EVP_PKEY_new_raw_private_key(EVP_PKEY_X25519, NULL, secret, CRYPTO_SCALAR);
    EVP_PKEY *peer =
        EVP_PKEY_new_raw_public_key(EVP_PKEY_X25519, NULL, peer_key, CRYPTO_SCALAR);
    EVP_PKEY_CTX *context = NULL;
    int result = CRYPTO_FAILED;
    if (own_key == NULL || peer == NULL) goto done;
    context = EVP_PKEY_CTX_new_from_pkey(NULL, own_key, NULL);
    if (context == NULL || EVP_PKEY_derive_init(context) != 1) goto done;
    if (EVP_PKEY_derive_set_peer(context, peer) != 1) goto done;
    if (EVP_PKEY_derive(context, out, &length) != 1 || length != CRYPTO_SCALAR) {
        result = CRYPTO_INVALID;
        goto done;
    }
    result = CRYPTO_OK;
done:
    if (result == CRYPTO_OK && CRYPTO_memcmp(out, zero, CRYPTO_SCALAR) == 0) {
        result = CRYPTO_INVALID;
    }
    if (result != CRYPTO_OK) OPENSSL_cleanse(out, CRYPTO_SCALAR);
    EVP_PKEY_CTX_free(context);
    EVP_PKEY_free(peer);
    EVP_PKEY_free(own_key);
    return result;
}

int32_t crypto_run(uint32_t operation, const uint8_t *input, uint64_t size, uint64_t first,
                   uint64_t second, uint64_t third, uint8_t *out, uint64_t outSize) {
    switch (operation) {
    case CRYPTO_SEAL:
    case CRYPTO_OPEN:
    case CRYPTO_SEAL_X:
    case CRYPTO_OPEN_X: {
        int extended = operation == CRYPTO_SEAL_X || operation == CRYPTO_OPEN_X;
        int sealing = operation == CRYPTO_SEAL || operation == CRYPTO_SEAL_X;
        uint64_t nonce = extended ? CRYPTO_NONCE_X : CRYPTO_NONCE;
        if (first != CRYPTO_KEY || second != nonce || first + second + third > size) {
            return CRYPTO_INVALID;
        }
        if (extended) {
            return crypto_aead_x(sealing, input, input + first, input + first + second, third,
                                 input + first + second + third,
                                 size - first - second - third, out, outSize);
        }
        return crypto_aead(EVP_chacha20_poly1305(), sealing, input, input + first,
                           input + first + second, third,
                           input + first + second + third, size - first - second - third, out,
                           outSize);
    }
    case CRYPTO_ARGON2ID:
        if (first > size || second > UINT32_MAX || (third >> 24) > UINT32_MAX) {
            return CRYPTO_INVALID;
        }
        return crypto_argon2id(input, first, input + first, size - first, (uint32_t)second,
                               (uint32_t)(third >> 24), (uint32_t)(third & 0xffffff), out,
                               outSize);
    case CRYPTO_AES_CBC_ENCRYPT:
    case CRYPTO_AES_CBC_DECRYPT:
        if (first + 16 > size) return CRYPTO_INVALID;
        return crypto_aes_cbc(operation == CRYPTO_AES_CBC_ENCRYPT, input, first, input + first,
                              input + first + 16, size - first - 16, out, outSize);
    case CRYPTO_AES_CTR:
        if (first + 16 > size) return CRYPTO_INVALID;
        return crypto_aes_ctr(input, first, input + first, input + first + 16,
                              size - first - 16, out, outSize);
    case CRYPTO_P256_GENERATE:
        if (outSize != CRYPTO_SCALAR + CRYPTO_POINT) return CRYPTO_INVALID;
        return crypto_generate(out);
    case CRYPTO_P256_PUBLIC:
        if (size != CRYPTO_SCALAR || outSize != CRYPTO_POINT) return CRYPTO_INVALID;
        return crypto_point_of(input, out);
    case CRYPTO_P256_SIGN:
        if (size < CRYPTO_SCALAR || outSize != 64) return CRYPTO_INVALID;
        return crypto_sign(input, input + CRYPTO_SCALAR, size - CRYPTO_SCALAR, out);
    case CRYPTO_P256_VERIFY:
        if (size < CRYPTO_POINT + 64) return CRYPTO_INVALID;
        if (crypto_check_point(input) != CRYPTO_OK) return CRYPTO_INVALID;
        return crypto_verify(input, input + CRYPTO_POINT, input + CRYPTO_POINT + 64,
                             size - CRYPTO_POINT - 64);
    case CRYPTO_P256_AGREE:
        if (size != CRYPTO_SCALAR + CRYPTO_POINT || outSize != CRYPTO_SCALAR) {
            return CRYPTO_INVALID;
        }
        return crypto_agree(input, input + CRYPTO_SCALAR, out);
    case CRYPTO_P256_CHECK:
        if (size != CRYPTO_POINT) return CRYPTO_INVALID;
        return crypto_check_point(input);
    case CRYPTO_SEAL_GCM:
    case CRYPTO_OPEN_GCM:
        if ((first != CRYPTO_KEY && first != 16) || second != CRYPTO_NONCE ||
            first + second + third > size) {
            return CRYPTO_INVALID;
        }
        return crypto_aead(first == 16 ? EVP_aes_128_gcm() : EVP_aes_256_gcm(),
                           operation == CRYPTO_SEAL_GCM, input,
                           input + first, input + first + second, third,
                           input + first + second + third, size - first - second - third,
                           out, outSize);
    case CRYPTO_ED25519_PUBLIC:
        if (size != CRYPTO_SCALAR || outSize != CRYPTO_SCALAR) return CRYPTO_INVALID;
        return crypto_raw_public(EVP_PKEY_ED25519, input, out);
    case CRYPTO_ED25519_SIGN:
        if (size < CRYPTO_SCALAR || outSize != 64) return CRYPTO_INVALID;
        return crypto_ed25519_sign(input, input + CRYPTO_SCALAR, size - CRYPTO_SCALAR, out);
    case CRYPTO_ED25519_VERIFY:
        if (size < CRYPTO_SCALAR + 64) return CRYPTO_INVALID;
        return crypto_ed25519_verify(input, input + CRYPTO_SCALAR, input + CRYPTO_SCALAR + 64,
                                     size - CRYPTO_SCALAR - 64);
    case CRYPTO_X25519_GENERATE:
        if (outSize != 2 * CRYPTO_SCALAR) return CRYPTO_INVALID;
        if (RAND_priv_bytes(out, CRYPTO_SCALAR) != 1) return CRYPTO_FAILED;
        return crypto_raw_public(EVP_PKEY_X25519, out, out + CRYPTO_SCALAR);
    case CRYPTO_X25519_PUBLIC:
        if (size != CRYPTO_SCALAR || outSize != CRYPTO_SCALAR) return CRYPTO_INVALID;
        return crypto_raw_public(EVP_PKEY_X25519, input, out);
    case CRYPTO_X25519_AGREE:
        if (size != 2 * CRYPTO_SCALAR || outSize != CRYPTO_SCALAR) return CRYPTO_INVALID;
        return crypto_x25519_agree(input, input + CRYPTO_SCALAR, out);
    case CRYPTO_HMAC_SHA1: {
        unsigned int written = 0;
        if (first > size || first > INT32_MAX || outSize != 20) return CRYPTO_INVALID;
        if (HMAC(EVP_sha1(), input, (int)first, input + first, size - first, out,
                 &written) == NULL || written != 20) {
            return CRYPTO_FAILED;
        }
        return CRYPTO_OK;
    }
    case CRYPTO_SHA1: {
        if (outSize != 20) return CRYPTO_INVALID;
        if (SHA1(input, size, out) == NULL) return CRYPTO_FAILED;
        return CRYPTO_OK;
    }
    case CRYPTO_MD5: {
        unsigned int written = 0;
        if (outSize != 16) return CRYPTO_INVALID;
        if (EVP_Digest(input, size, out, &written, EVP_md5(), NULL) != 1 || written != 16) {
            return CRYPTO_FAILED;
        }
        return CRYPTO_OK;
    }
    default:
        return CRYPTO_INVALID;
    }
}
